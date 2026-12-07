"""通用日志前端：终端帧、结构化消息和常见时间/级别头。"""

import json
import re
from reprlib import Repr


_ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)')
_DATE = re.compile(
    r'(?:\[?(?:\d{2,4}[-/.]\d{1,2}[-/.]\d{1,2}[T -][\d:.,+Z-]+'
    r'|\d{2}[-.]\d{2}\s+\d{2}:[\d:.]+)\]?'
    r'|\[\w{3}\s+\w{3}\s+\d{1,2}\s+[\d:]+\s+\d{4}\]'
    r'|\b\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+'
    r'|\b\d{6}\s+\d{6}\s+\d+'
    r'|\b\d{8}-\d{1,2}:[\d:]+\|[^|]+\|\d+\|)')
_LEVEL = re.compile(r'(?:^|\s|\[)(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|FATAL|CRITICAL)'
                    r'(?=\]|[, :|\s]|$)[\], :|]*', re.I)
_HEADER = re.compile('(?:' + _DATE.pattern + r')(?:(?:\s+\d+){0,2}\s*(?:-\s*)?\[?'
                     r'(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|FATAL|CRITICAL|[VDIWEF])'
                     r'(?=\]|[, :|\s]|$)[\], :|]*)?', re.I)
_COMPONENT = re.compile(r'^[\w.$/()@-]+(?:\[\d+\])?:\s+')
_CONTEXT = re.compile(r'^\[(?:[^\[\]\n]|\[[^\]\n]*\])*\]\s*')
_CLUSTER = re.compile(r'^\d+\s+\S+\s+\S+\s+\S+\s+\d{10}\s+\d+\s+')
_NOTE = re.compile(r'\(\d+(?:\.\d+)?\s*(?:[KMGTPE]?i?B|bytes?|[mun]?s)\)', re.I)
_ARCH = re.compile(r'\s+(?:\*(?:32|64)\b|\((?:x86|x64|amd64|arm64|32-bit|64-bit)\))')
_PID = re.compile(r'^\d+\s+\d+\s+[VDIWEF]\s+')
_EPOCH = re.compile(r'^(?:-\s+)?\d{10}\b')
_PACKAGE = re.compile(r'^(?:[\w$-]+\.){2,}[\w$-]+\s+')
_FACILITY = re.compile(r'^[A-Z][A-Z0-9_]{1,15}\s{2,}')
_TIME_COLUMN = re.compile(r'(?<!\S)(?=\[?(?:\d{2,8}[-/.]\d|\d{6}\s+\d{6}))')
_PREVIEW = Repr(maxlevel=2, maxdict=3, maxlist=3, maxtuple=3, maxstring=128)



class UniversalLogAdapter:
    def __init__(self, log_format='text'):
        self.log_format = log_format

    def adapt(self, event):
        text = event.raw_line
        json_fatal = False
        if '\x1b' in text:
            text = _ANSI.sub('', text)
        # CRLF 是换行；其余 CR 的最后一个可见帧代表当前终端状态。
        text = text.rstrip('\r\n')
        if '\r' in text:
            text = text.rsplit('\r', 1)[-1]
        text = text.strip()
        if text.startswith('{'):
            try:
                data = json.loads(text)
            except ValueError:
                data = None
            if isinstance(data, dict):
                json_fatal = any(str(data.get(k, '')).upper() in {'FATAL', 'CRITICAL'}
                                 for k in ('level', 'severity', 'loglevel'))
                for key in ('message', 'msg', 'text', 'log', 'event'):
                    if isinstance(data.get(key), str):
                        text = data[key]
                        break
                else:
                    # 无消息字段的大型结构属于元数据，避免全树字符串化与下游重扫。
                    preview = _PREVIEW.repr if len(text) > 8192 else str
                    text = ' '.join(f'{k}={preview(v)}' for k, v in sorted(data.items())
                                    if k.lower() not in {'time', 'timestamp', 'ts', 'pid', 'tid'})
        # 仅在有限头部窗口内寻找结构证据，正文状态词不充当级别。
        head = text[:256]
        epoch = _EPOCH.match(head) if head[:1].isdigit() or head.startswith('-') else None
        date = _HEADER.match(head) if epoch is None else None
        if date is None and epoch is None:
            # 非行首时间只允许由一个文件/节点列引导，避免扫描长正文。
            offset = head.find(' ') + 1
            if offset:
                date = _HEADER.match(head, offset)
        if date is None and epoch is None:
            for column in _TIME_COLUMN.finditer(head[:128]):
                date = _HEADER.match(head, column.start())
                if date is not None:
                    break
        structured = date is not None or epoch is not None
        level = date if date and date.group(1) else None
        if level is None and structured:
            upper = head[date.end() if date else 0:].upper()
            if ('INFO' in upper or 'WARN' in upper or 'ERROR' in upper or 'DEBUG' in upper
                    or 'NOTICE' in upper or 'TRACE' in upper or 'FATAL' in upper or 'CRITICAL' in upper):
                level = _LEVEL.search(head, date.end() if date else 0)
        elif level is None:
            level = _LEVEL.match(head)
        if level and (structured or level.start() == 0):
            fatal = level.group(1).upper() in {'FATAL', 'CRITICAL'}
            text = text[level.end():]
            if text.startswith('['):
                text = _CONTEXT.sub('', text, count=1).lstrip('- ')
            prefix = text[:256].split(None, 1)[0] if text else ''
            if prefix.endswith(':'):
                text = _COMPONENT.sub('', text, count=1)
                prefix = text[:256].split(None, 1)[0] if text else ''
            # 无冒号的点分组件列，以及多空格分隔的设施列。
            if '.' in prefix:
                text = _PACKAGE.sub('', text, count=1)
            if '  ' in text[:32]:
                text = _FACILITY.sub('', text, count=1)
            for _ in range(4):
                if not text.startswith('['):
                    break
                text = _CONTEXT.sub('', text, count=1).lstrip('- ')
            if fatal:
                text = 'fatal error ' + text
        elif date:
            text = text[date.end():].lstrip()
            # 短日期后可跟随 PID/TID 与单字母级别。
            if text[:1].isdigit():
                text = _PID.sub('', text, count=1)
            if text.startswith('['):
                text = _CONTEXT.sub('', text, count=1)
            if text and text[:256].split(None, 1)[0].endswith(':'):
                text = _COMPONENT.sub('', text, count=1)
        elif head[:1].isdigit():
            text = _CLUSTER.sub('', text, count=1)
        if len(text) <= 8192:
            if ')' in text and '(' in text:
                text = _NOTE.sub('', text)
            if ('*' in text or '(x' in text or '(amd64)' in text or '(arm64)' in text
                    or '(32-bit)' in text or '(64-bit)' in text):
                text = _ARCH.sub('', text)
        return ('fatal error ' if json_fatal else '') + text.strip()


_STACK_FRAME = re.compile(r'^(?:File "[^"\n]+",\s*line\s+\d+|at\s+\S+(?:\([^)\n]*\)|:\d+)|\.\.\.\s+\d+\s+more\b)', re.I)
_STACK_PROMPT = re.compile(r'[\[(]y/n[\])]|(?:continue|confirm|proceed)\b.{0,30}\?|'
                           r'^(?:enter|type|provide)\b.{0,80}[:：]$|press (?:enter|any key)|'
                           r'请输入|是否继续|请选择', re.I)


class MultilineStackAdapter(UniversalLogAdapter):
    """可选 Adapter 插件：将多行堆栈中间帧折叠为单一模板，保留堆栈头与根因异常。"""

    def __init__(self, log_format='text', *, max_frames=64):
        if type(max_frames) is not int or max_frames <= 0:
            raise ValueError('max_frames 须为正整数')
        super().__init__(log_format)
        self.max_frames = max_frames
        self._stack_frames = {}

    def adapt(self, event):
        raw_body = event.raw_line.rstrip('\r\n')
        if '\x1b' in raw_body:
            raw_body = _ANSI.sub('', raw_body)
        if '\r' in raw_body:
            raw_body = raw_body.rsplit('\r', 1)[-1]
        text = super().adapt(event)
        lower = text.lower()
        key = (event.source_id, event.stream)
        if ('traceback (most recent' in lower or 'unhandled exception' in lower
                or 'stack trace:' in lower or lower.startswith('panic:')
                or 'caused by:' in lower or 'during handling of the above exception' in lower
                or 'the above exception was the direct cause' in lower):
            self._stack_frames[key] = 0
            return text
        if key in self._stack_frames:
            if (not _STACK_PROMPT.search(text) and self._stack_frames[key] < self.max_frames
                    and (_STACK_FRAME.match(text)
                         or (self._stack_frames[key] > 0 and raw_body.startswith(('    ', '\t'))))):
                self._stack_frames[key] += 1
                return 'stack frame (folded)'
            del self._stack_frames[key]
        return text
