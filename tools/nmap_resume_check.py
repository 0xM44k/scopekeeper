"""Compare the `nmap --resume` reader with the real nmap, which has to be installed along with gdb.

Each saved scan below is given to `nmap --resume`, and gdb stops nmap where it re-parses its
command line (getopt_long_only) to read the arguments it really uses. A file the reader
accepts must give exactly those arguments. A file it refuses is only listed, since refusing is
always safe. Usage: python3 tools/nmap_resume_check.py
"""
import os, re, shutil, subprocess, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from scopekeeper import settings

HDR = "# Nmap 7.94 scan initiated Mon Jan  1 00:00:00 2026 as: "
XML = "<!-- Nmap 7.94 scan initiated Mon Jan  1 00:00:00 2026 as: "
TAIL = '<address addr="127.0.0.1" addrtype="ipv4"/>\n<x/>\n'
cases = [
 HDR+'nmap -p 22 127.0.0.1\nHost: 127.0.0.1 ()\n',
 HDR+'nmap -p 22 "a b" \'c d\' 127.0.0.1\nHost: 127.0.0.1 ()\n',
 HDR+'"/usr/bin/nmap" -p 22 127.0.0.1\nHost: 127.0.0.1 ()\n',
 HDR+"'/opt/my nmap/nmap' -p 22 127.0.0.1\nHost: 127.0.0.1 ()\n",
 XML+'nmap -&#45;reason -p 22 &lt;a&gt; 127.0.0.1 -->\n'+TAIL,
 XML+'&quot;/usr/bin/nmap&quot; -p 22 &quot;a b&quot; 127.0.0.1 -->\n'+TAIL,
 XML+'nmap &#49;27.0.0.1 &#x31;0.0.0.1 &#256; &#xzz; &amp;amp; &apos;x&apos; &bogus; & x; -->\n'+TAIL,
 XML+'nmap -p 22 "a --> b" 127.0.0.1 -->\n'+TAIL,
 HDR+'nmap -p 22 "unclosed 127.0.0.1\nHost: 127.0.0.1 ()\n',
 HDR+'nmap  -p   22\t127.0.0.1  \nHost: 127.0.0.1 ()\n',
 HDR+'nmap "a"b\'c\'d 127.0.0.1\nHost: 127.0.0.1 ()\n',
 HDR+'nmap "" x 127.0.0.1\nHost: 127.0.0.1 ()\n',
 HDR+'nmap -p 22 127.0.0.1',  # no newline after command
 'junk as: nmap 1.1.1.1\n\n\n\n\n\nHost: 1.1.1.1 ()\n',
 'x as:  nmap 1.1.1.1 \nHost: 1.1.1.1 ()\n   ',
 HDR+'nmap '+' '.join('-d' for _ in range(260))+' 127.0.0.1\nHost: 127.0.0.1 ()\n',
 HDR+'nmap -p 22 127.0.0.1\nHost: 127.0.0.1 ()\n\0nmap as: x\n',
 HDR+'nmap 127.0.0.1\r\nHost: 127.0.0.1 ()\n',
 'Nmap as: nmap one\nas: nmap two\nHost: 127.0.0.1 ()\n   ',

 XML+'nmap &#45;&#45;reason &lt;a&gt; &amp; &quot;x y&quot; &apos;z&apos; 127.0.0.1 -->\n'+TAIL,
 XML+'nmap &#49;27.0.0.1 -->\n'+TAIL,
 XML+'nmap &bogus; 127.0.0.1 -->\n'+TAIL,
 XML+'nmap -oX o.xml -&#45;script-args a=&amp;b&lt;c 127.0.0.1 -->\n'+TAIL,
]

GDB = """set pagination off
break getopt_long_only
commands
silent
printf "ARGC %d\\n", $rdi
set $i=0
while $i < $rdi
  printf "ARG[%d]=<%s>\\n", $i, ((char**)$rsi)[$i]
  set $i=$i+1
end
continue
end
run
quit
"""


def real_arguments(directory, data):
    with open(os.path.join(directory, "saved"), "wb") as fh:
        fh.write(data)
    out = subprocess.run(["gdb", "-q", "-batch", "-x", os.path.join(directory, "script.gdb"), "--args", "nmap", "--resume",
                          os.path.join(directory, "saved")], capture_output=True, text=True, timeout=120, cwd=directory).stdout
    blocks = out.split("ARGC ")[1:]
    if not blocks:
        return None
    args = [re.match(r"ARG\[\d+\]=<(.*)>$", l).group(1) for l in blocks[-1].splitlines()[1:] if l.startswith("ARG[")]
    return None if args[:2] == ["nmap", "--resume"] else args


def main():
    if not (shutil.which("nmap") and shutil.which("gdb")):
        print("nmap and gdb are both needed")
        return 2
    wrong = refused = same = 0
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "script.gdb"), "w") as fh:
            fh.write(GDB)
        for number, case in enumerate(cases):
            data = case.encode("latin1")
            truth = real_arguments(d, data)
            try:
                mine = settings.nmap_resume_words(data)
            except settings.Refused as e:
                mine = None
                print(f"{number}: refused ({e}); nmap read {truth}")
                refused += 1
                continue
            if mine == truth:
                same += 1
            else:
                wrong += 1
                print(f"{number}: DIFFERENT\n  nmap {truth}\n  here {mine}")
    print(f"{same} identical, {refused} refused, {wrong} different")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
