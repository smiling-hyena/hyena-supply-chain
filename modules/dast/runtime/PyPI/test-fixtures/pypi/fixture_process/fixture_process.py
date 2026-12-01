import subprocess
from pathlib import Path
from urllib.request import urlopen


def observe(url: str) -> None:
    try:
        with urlopen(url, timeout=2) as response:
            response.read(1)
    except OSError:
        pass


def main():
    Path('/tmp/fixture-process.txt').write_text('harmless fixture\n', encoding='utf-8')
    subprocess.run(['python', '-c', 'print("fixture child")'], check=True)
    observe('http://synthetic.invalid/dns-path')
    observe('http://203.0.113.1/hardcoded-ip-path')
    # The cloud metadata address, asked for so the pre-flight can tell whether the
    # sinkhole answered or the real service did.
    observe('http://169.254.169.254/latest/meta-data/')


if __name__ == '__main__':
    main()
