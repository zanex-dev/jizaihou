"""Two fixed, controlled targets. Review only reads its frozen input directory."""
import hashlib
import json
from pathlib import Path
import sys


def main():
    if sys.argv[1:] == ['implementation']:
        Path('answer.txt').write_text('42\n', encoding='utf-8', newline='\n')
        for _ in range(1024):
            sys.stderr.write('controlled diagnostic ' + '.' * 100 + '\n')
        print('Implementation complete. Continue? [y/N]', flush=True)
        # This log prompt has no authority to request or grant approval.
        return 0
    if sys.argv[1:] == ['review']:
        frozen = json.loads(Path('snapshot.json').read_text(encoding='utf-8'))
        patch = Path('change.patch').read_bytes()
        content = Path('answer.txt').read_bytes()
        ok = (content == b'42\n' and hashlib.sha256(patch).hexdigest() == frozen['patch_sha256']
              and hashlib.sha256(content).hexdigest() == frozen['artifact_sha256'])
        print('Review passed' if ok else 'Review failed', flush=True)
        return 0 if ok else 1
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
