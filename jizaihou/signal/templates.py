"""有界结构路由、枚举保护与基数熵驱动的延迟等价归并。"""

from dataclasses import dataclass
from hashlib import blake2s
from math import log2
import re


_DIGIT = re.compile(r'\d')
_VARIABLE = re.compile(r'https?://\S+|(?:/[^\s/]+){2,}|0x[\da-fA-F]+|[\w.-]*\d[\w.:/@+\\-]*')
_ENUM_VALUE = (r'(?:[A-Za-z]{1,24}|(?=[A-Z_]{3,24}(?![A-Z_]))[A-Z]+(?:_[A-Z]+)+'
               r'|[\u4e00-\u9fff]{1,12})')
_WORD = re.compile('^' + _ENUM_VALUE + '$')
_QUOTED = re.compile(r'^(?:"[^"\s]+"|\x27[^\x27\s]+\x27|<[^<>\s]+>)$')
_TECH = re.compile(r'^(?:(?:[\w$-]+\.){2,}[\w$-]+(?::\d+|/\S+)?|[\w.-]+\.exe)[},:;]?$')
_QUANTITY = re.compile(r'<?\b\d+(?:\.\d+)?\s+(?:sec(?:onds?)?|msec|ms|usec)\b', re.I)
_CALENDAR = re.compile(r'\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\w{3}\s+\d{1,2}\s+[\d:]+\s+\d{4}\b')
_HOST = re.compile(r'^[\w.-]+:\d+[,:;]?$')
_ASSIGN = re.compile(r'(=)(?:"[^"]*"|\x27[^\x27]*\x27|[^,;\s]+)')
_ENUM_ASSIGN = re.compile(r'''^([A-Za-z_]\w*=)(["']?)(''' + _ENUM_VALUE + r''')\2([,;]?)$''')
_IDENTITY = re.compile(r'(\b(?:for (?:invalid )?user|invalid user|password for)\s+)[\w.-]+', re.I)
_ALPHA_KEEP = re.compile(r'[A-Za-z_=]')
_DIGIT_KEY = bytes.maketrans(b'0123456789', b'##########')


def _enum(word):
    return bool(_WORD.fullmatch(word.strip('.,:;!?()[]{}"\x27')) or _ENUM_ASSIGN.fullmatch(word))


@dataclass(frozen=True, slots=True)
class ExtractedSlots:
    matched: bool
    positional: tuple[str, ...]
    named: dict[str, str]


def _extract_values(text, template):
    # 字面锚点单向前进；避免多个通配符在失配尾部进行组合回溯。
    parts = template.split('<*>')
    if not text.startswith(parts[0]):
        return None
    cursor, values = len(parts[0]), []
    for i, anchor in enumerate(parts[1:], 1):
        if i == len(parts) - 1:
            if not text.endswith(anchor):
                return None
            end = len(text) - len(anchor)
        else:
            end = text.find(anchor, cursor + 1) if anchor else cursor + 1
        if end <= cursor:
            return None
        values.append(text[cursor:end])
        cursor = end + len(anchor)
    return tuple(values) if cursor == len(text) else None


def extract_template_slots(text: str, template: str) -> ExtractedSlots:
    """按需从适配文本抽槽；先逐词精确对齐，再以字面锚点容纳多词变量。"""
    missing = ExtractedSlots(False, (), {})
    if not isinstance(text, str) or not isinstance(template, str):
        return missing
    template = re.sub(r'^\d+:', '', template)
    words, patterns = text.split(), template.split()
    values = []
    if len(words) == len(patterns):
        for word, pattern in zip(words, patterns):
            extracted = _extract_values(word, pattern)
            if extracted is None:
                break
            values.extend(extracted)
        else:
            return ExtractedSlots(True, tuple(values), _named_slots(template, values))
    values = _extract_values(' '.join(words), ' '.join(patterns))
    if values is None:
        return missing
    return ExtractedSlots(True, values, _named_slots(template, values))


def _named_slots(template, values):
    named = {}
    for prefix, value in zip(template.split('<*>')[:-1], values):
        if prefix.endswith('='):
            # 从等号向前读连续键名，避免长字面锚点上的无锚搜索回溯。
            key = re.match(r'[\w.-]+', prefix[-2::-1])
            if key:
                named[key[0][::-1]] = value
    return named


class OnlineTemplateMiner:
    def __init__(self, similarity=0.6, bucket_limit=48, cache_limit=8192):
        self.similarity, self.bucket_limit = similarity, bucket_limit
        self.cache_limit = max(1, cache_limit)
        self.cache, self.words, self.normalized = {}, {}, {}
        self.buckets, self.signatures, self.contexts = {}, {}, {}
        self.folded = {}
        self.templates, self.labels, self.parents = [], [], []
        self.frequencies, self.observers = [], []
        self.epoch = 0

    def _put(self, mapping, key, value):
        if len(mapping) >= self.cache_limit and key not in mapping:
            mapping.pop(next(iter(mapping)))
        mapping[key] = value

    def _mask(self, word):
        # 超长单槽载荷视为不透明变量，限制每个缓存项和正则的工作量。
        if len(word) > 256:
            return '<*>'
        if word.isalpha():
            masked = word
        elif word.isdecimal():
            masked = '<*>'
        elif word.startswith(('http://', 'https://', '/', '\\')):
            masked = '<*>'
        elif '=' in word:
            enum = _ENUM_ASSIGN.fullmatch(word)
            masked = (word if enum and enum[1].lower() not in {'user=', 'username='}
                      else _VARIABLE.sub('<*>', _ASSIGN.sub(r'\1<*>', word)))
        elif (':' in word and _HOST.fullmatch(word)) or '~' in word and _DIGIT.search(word):
            masked = '<*>'
        elif ('.' in word and _TECH.fullmatch(word)
              or word.startswith(('"', "'", '<')) and _QUOTED.fullmatch(word) and not _enum(word)):
            masked = '<*>'
        elif _DIGIT.search(word):
            masked = _VARIABLE.sub('<*>', word)
        else:
            masked = word
        if '<*>' in masked and not _ALPHA_KEEP.search(masked):
            masked = '<*>'
        self._put(self.words, word, masked)
        return masked

    def _root(self, index):
        while self.parents[index] != index:
            self.parents[index] = self.parents[self.parents[index]]
            index = self.parents[index]
        return index

    def canonicalize(self, labels):
        canonical = {label: self.labels[self._root(i)] for i, label in enumerate(self.labels)}
        resolve = canonical.get
        return tuple(resolve(label, label) for label in labels)

    def _root_index(self, label: str) -> int | None:
        if not isinstance(label, str):
            return None
        index, separator, _ = label.partition(':')
        if separator and index.isdecimal() and len(index) <= 12:
            # 标签外部可注入；不将同编号的任意正文误当作本矿工标签。
            number = int(index)
            if number < len(self.labels) and self.labels[number] == label:
                return self._root(number)
        return None

    def resolve(self, label: str) -> str:
        root = self._root_index(label)
        return self.labels[root] if root is not None else label

    def extract(self, text: str, template: str) -> ExtractedSlots:
        # 稳定标签正文可能早于延迟归并；本实例标签按当前模板正文抽槽。
        root = self._root_index(template)
        if root is not None:
            template = ' '.join(self.templates[root])
        return extract_template_slots(text, template)

    def _observe(self, index):
        self.frequencies[index] += 1
        if not self.observers[index]:
            return index if self.parents[index] == index else self._root(index)
        for context in tuple(self.observers[index]):
            variants = self.contexts.get(context)
            if context in self.folded or variants is None:
                self.observers[index].remove(context)
                continue
            if len(variants) < 6:
                continue
            total = sum(self.frequencies[i] for i in variants.values())
            entropy = -sum(n / total * log2(n / total) for i in variants.values()
                           if (n := self.frequencies[i]))
            if entropy >= 2.25:
                root = min(self._root(i) for i in variants.values())
                merged = False
                for i in variants.values():
                    merged = merged or self._root(i) != root
                    self.parents[self._root(i)] = root
                if merged:
                    self.epoch += 1
                template = list(self.templates[root])
                template[context[0]] = context[2] + '<*>'
                self.templates[root] = tuple(template)
                self._put(self.folded, context, root)
                self.contexts.pop(context, None)
                for member in variants.values():
                    if context in self.observers[member]:
                        self.observers[member].remove(context)
        return index if self.parents[index] == index else self._root(index)

    def feed(self, text):
        # 等长数字变化已属于变量；避开赋值键与原生占位符，提前复用整行缓存。
        cache_key = (('digits', text.encode('utf-8').translate(_DIGIT_KEY))
                     if len(text) <= 4096 and '=' not in text and '#' not in text else
                     text if len(text) <= 4096 else ('digest', blake2s(text.encode()).digest()))
        cached = self.cache.get(cache_key)
        if cached is not None:
            return self.labels[self._observe(cached)]
        # 大载荷保留头尾锚点；相位槽仍收到完整原文，不受挖掘预算影响。
        prepared = text if len(text) <= 8192 else text[:4096] + ' <*> ' + text[-4096:]
        prepared = _CALENDAR.sub('<*>', prepared) if ' at ' in prepared else prepared
        lower = prepared.lower()
        if 'user ' in lower or 'password for ' in lower:
            prepared = _IDENTITY.sub(r'\1<*>', prepared)
        if ' sec' in prepared or ' ms' in prepared:
            prepared = _QUANTITY.sub('<*>', prepared)
        words_get = self.words.get
        tokens = []
        append = tokens.append
        for word in prepared.split(maxsplit=256):
            masked = words_get(word)
            append(masked if masked is not None else self._mask(word))
        tokens = tuple(tokens) or ('<EMPTY>',)
        known = self.normalized.get(tokens)
        if known is not None:
            self._put(self.cache, cache_key, known)
            return self.labels[self._observe(known)]
        signature = tuple(t for t in tokens if t != '<*>')
        sigkey = signature if signature else ('<*>', len(tokens))
        best = self.signatures.get(sigkey)
        first = signature[0] if signature else '<*>'
        key = (len(tokens), first)
        tailkey = ('tail', len(tokens), signature[-1] if signature else '<*>')
        bucket = self.buckets.get(key) or self.buckets.get(tailkey, ())
        fallback = not self.buckets.get(key)
        pending = []
        if best is None:
            for index in bucket:
                index = self._root(index)
                template = self.templates[index]
                if len(template) != len(tokens):
                    continue
                mismatches = []
                constants = matches = 0
                for i, (a, b) in enumerate(zip(tokens, template)):
                    constants += '<*>' not in b
                    if a != b:
                        mismatches.append((i, a, b))
                    elif '<*>' not in a:
                        matches += 1
                score = matches / max(constants, len(signature), 1)
                if len(mismatches) == 1:
                    pos, a, b = mismatches[0]
                    prefix = a.split('=', 1)[0] + '=' if '=' in a else ''
                    context = (pos, tokens[:pos] + tokens[pos+1:], prefix)
                    folded = self.folded.get(context)
                    if folded is not None:
                        best = self._root(folded)
                        break
                if len(mismatches) == 1 and all(_enum(w) for w in mismatches[0][1:]):
                    pos, a, b = mismatches[0]
                    prefix = a.split('=', 1)[0] + '=' if '=' in a else ''
                    other = b.split('=', 1)[0] + '=' if '=' in b else ''
                    if prefix == other:
                        context = (pos, tokens[:pos] + tokens[pos+1:], prefix)
                        pending.append((context, a, b, index))
                elif (not fallback and score >= max(self.similarity, 1 - 1 / max(2, constants))
                      and not any(_enum(a) or _enum(b) for _, a, b in mismatches)):
                    best = index
                    break
        if best is None:
            if len(self.templates) >= self.cache_limit:
                return 'overflow:' + blake2s(repr(tokens).encode(), digest_size=12).hexdigest()
            best = len(self.templates)
            self.templates.append(tokens)
            self.labels.append(f'{best}:' + ' '.join(tokens)[:160])
            self.parents.append(best)
            self.frequencies.append(0)
            self.observers.append([])
            for route in (key, tailkey):
                if route not in self.buckets:
                    self._put(self.buckets, route, [])
                if len(self.buckets[route]) < self.bucket_limit:
                    self.buckets[route].append(best)
        for context, a, b, index in pending:
            variants = self.contexts.get(context)
            if variants is None:
                variants = {b: index}
                self._put(self.contexts, context, variants)
            if len(variants) < 32:
                variants.setdefault(a, best)
                for member in (index, best):
                    watches = self.observers[member]
                    if context not in watches and len(watches) < self.bucket_limit:
                        watches.append(context)
        observed = best
        best = self._observe(best)
        self._put(self.signatures, sigkey, best)
        self._put(self.normalized, tokens, observed)
        self._put(self.cache, cache_key, observed)
        return self.labels[best]
