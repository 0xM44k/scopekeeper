# scopekeeper

A scope guard and tamper-evident log for **authorised** security testing. It does not scan or attack anything.

After an engagement a tester gets asked two things: *were you allowed to touch that?* and *what exactly did you run?* scopekeeper answers both. You write the authorised scope and time window into a small JSON file. You then run your tools through `scopekeeper run`, which checks the targets in the command against that file, refuses anything it cannot place inside the scope, and records what happened in a log that shows later edits.

It is pure Python (3.9 or newer) with no dependencies, and it makes no network connections or DNS lookups of its own. Signing log entries is optional and uses the OpenSSH tools already on most systems.

## Install and run

```bash
pip install git+https://github.com/0xM44k/scopekeeper
```

```bash
scopekeeper init engagement.json          # a template: edit it to match your written authorisation
scopekeeper check engagement.json 10.10.0.5 app.example.com
scopekeeper run engagement.json --log eng.jsonl -- nmap -sV 10.10.0.5
scopekeeper run engagement.json --log eng.jsonl --dry-run -- nmap -iL targets.txt
scopekeeper note eng.jsonl "Weak TLS settings on host A" --evidence screenshot.png
scopekeeper verify eng.jsonl              # prints the head hash: keep it somewhere you cannot edit
scopekeeper verify eng.jsonl --expect-head <hash>
scopekeeper report eng.jsonl > log.md
```

`check`, `verify` and `report` can print JSON (`--json`, or `--format json` for `report`), so a pipeline can gate on the exit code and still read the details.

Exit codes: `check` returns 0 when every target is in scope, 1 when any is not and 2 on an error. `run` returns the command's own exit code, 3 when it refuses and 2 on an error. If a command ran but its closing log entry could not be written, scopekeeper says so and does not report success.

## The scope file

| Field | Meaning |
| --- | --- |
| `engagement` | A name for the job |
| `authorized_by` | Who authorised it, with the reference of the written authorisation |
| `window.start`, `window.end` | ISO 8601 times with a timezone |
| `in_scope` | `domains` (`app.example.com` is exact; `*.example.com` is any subdomain but not the apex), `cidrs`, `ips` |
| `out_of_scope` | The same three lists. Exclusions win |

`examples/engagement.json` is a complete example.

## What gets checked

scopekeeper reads URLs, addresses, networks and hostnames from the command line, and from target list files such as `nmap -iL`. Several tools hide targets where a word-by-word reading misses them, so these have their own rules, which also apply behind `sudo`, `timeout` and similar:

| Case | Examples | What happens |
| --- | --- | --- |
| Target list file | `wget -i`, `nmap -iL`, `fping -f`, `masscan --includefile`, `hydra -M`, `whatweb -i`, `sqlmap -m` | The file is read and every entry is checked |
| Settings file that is understood | `curl -K`, `wget --config` / `-e`, `masscan -c`, `dig -f`, `ssh -F`, `nmap --resume FILE` | Followed, see below |
| Settings that are not followed | `masscan --resume`, `nmap --resume` with other options, `ssh -o ProxyCommand=…`, `sqlmap -c`, `amass -config`, `zmap -C` | Refused |
| A value that is always a machine | `curl -x`, `nc -x`, `nmap -b` / `--dns-servers`, `openssl s_client -connect`, `hping3 --spoof`, `ssh -J` | Checked; a one-word name is refused |
| A one-word destination | `curl intranet`, `nmap dc01`, `ssh dc01` | Refused: it cannot be matched to the scope |
| A name with a prefix length | `nmap host.example.com/24` | Refused: this scans the 256 addresses around the name |
| An option that contacts another server | `traceroute -A` | Refused |

The same rules cover the other names these programs are installed under, such as `netcat`, `slogin` and `traceroute6`. Rules are chosen by name, so a renamed copy only gets the word-by-word reading.

### Settings files

A settings file is followed only when every line in it is understood. One unfamiliar line, even a harmless one, refuses the command.

| Tool | What is accepted |
| --- | --- |
| `curl -K` | Long option names from a fixed list, one value per line. URLs, proxies and address mappings are checked like command-line values |
| `wget --config`, `-e` | Settings that cannot add an address or a proxy, such as `tries`, `timeout`, `user_agent` and `robots` |
| `masscan -c`, `--conf` | `range` / `ip` lines (checked), plus rate, port and output settings |
| `dig -f` | Each line is checked like a `dig` command. dig skips comment lines only before its first query, so later ones are checked as queries too |
| `nmap --resume FILE` | Only when it is the whole command, as nmap itself requires. The command saved in the file is read the way nmap reads it (after its first ` as: `, the XML entities decoded, then split with nmap's own quoting rules) and checked like a typed one, including any `-iL` list in it |
| `ssh -F`, `scp -F`, `sftp -F` | `Host`, `HostName`, `ProxyJump` and keywords that do not change the destination. Aliases are resolved the way ssh resolves them, and every jump host is checked |

For ssh, `Match`, `Include`, `ProxyCommand`, port forwarding and `%` tokens are refused. A destination typed with a dot in it must be in scope itself, even when the file points it elsewhere.

These files are read only when the tool is run directly or behind `sudo`, `timeout`, `nice`, `nohup`, `time` or `stdbuf` without options that change what files it sees. They must be ordinary files of at most 1 MiB in plain ASCII (the null device is fine). The log records the SHA-256 of every list and settings file that was read, and `run` checks them again just before starting the command.

## The log

Each entry is one line of JSON that includes a SHA-256 hash of its content and of the entry before it. `run` and `refused` entries record the command, the hash of the scope file and the verdict for each target; `exit` entries record the result. Several processes can write to the same log at once, on Linux, macOS and Windows.

A hash chain alone shows edits in the middle of the file. Someone who can edit the file could still rebuild the whole chain, so there are two optional protections, which can be combined.

### Signatures: who wrote each entry

Each tester signs with their own SSH key. The reviewer keeps an OpenSSH *allowed signers* file with one line per person: their name, then their public key.

```text
alice ssh-ed25519 AAAA...
bob   ssh-ed25519 AAAA...
```

```bash
scopekeeper run engagement.json --log eng.jsonl --actor alice --sign-key ~/.ssh/id_ed25519 -- nmap -sV 10.10.0.5
scopekeeper verify eng.jsonl --allowed-signers testers.txt
```

With `--allowed-signers`, every entry must be signed by a key listed for the name recorded as its actor. Nobody can write an entry in a colleague's name without that colleague's key, and changing an earlier entry breaks the signatures made after it.

- Set the key once with `SCOPEKEEPER_SIGN_KEY`. For an encrypted key, load it into `ssh-agent` and pass the public key file; otherwise you are asked for the passphrase for every entry.
- Names may use letters, digits and `. _ @ + -`.
- List people by exact name. A pattern such as `*` in the allowed signers file lets that key sign for anyone.
- A log is signed throughout or not at all.
- A signature shows who held the key. It does not prove the time (that is the writer's clock) or that the machine behaved as recorded. The authors of the latest entries can still remove or rewrite their own entries at the end, which only a recorded head hash will reveal.

This needs `ssh-keygen` from OpenSSH 8.2 or newer. It is tested with the OpenSSH on GitHub's Linux, macOS and Windows runners.

### Seals: a shared secret

```bash
scopekeeper keygen eng.key
scopekeeper run engagement.json --log eng.jsonl --key-file eng.key -- nmap -sV 10.10.0.5
scopekeeper verify eng.jsonl --key-file eng.key
```

A seal is an HMAC-SHA256 of the entry's hash. It is simpler than signatures and stops anyone without the key from rebuilding the log. Because the key is shared, whoever can verify can also forge, so it does not show who wrote an entry. Keep the key away from the machine under test and from whoever holds the log. On Windows the key file gets the permissions of its folder.

## How it was tested

The rules are compared with the real programs inside an isolated Linux network namespace with its own DNS server, capturing every outgoing IPv4 packet. A command fails the test if scopekeeper allows it and the program then contacts an address, or looks up a name, that was never checked.

- About 7,500 generated commands using settings files were run this way against curl, wget, masscan, dig, ssh, scp and sftp. None of those scopekeeper allowed reached an unchecked address or name.
- The ssh settings reader was compared with `ssh -G` on thousands of generated configuration files, with no differences in the host or jump chosen.
- A larger set built for the other tool rules was run again on 0.6.0: of 23,469 command lines, 11,587 were refused and 11,882 ran. None of those that ran sent a packet to an unchecked address. 190 made a program look up an unchecked name, in the cases listed under Limits.
- Building the settings support turned up faults that are fixed in 0.6.0, including `masscan --config` being accepted without the file being read in 0.5.0. See the changelog.

The rules for `curl`, `wget`, `nmap`, `fping`, `masscan`, `ssh`, `nc`, `dig`, `ping`, `traceroute`, `openssl` and `hping3` have been run against the real programs. `ncat` and `telnet` were compared mainly for options that take no value, and `scp` and `sftp` mainly for settings files. The rules for `hydra`, `sqlmap`, `whatweb`, `nikto`, `testssl`, `zmap`, `rsync`, `subfinder` and `amass` follow their documentation and are covered by unit tests only. The `nmap --resume` reader is compared with nmap 7.94 under gdb by `tools/nmap_resume_check.py`. Details and program versions are in [docs/RESEARCH.md](docs/RESEARCH.md).

## Limits

- **It is a guard rail against mistakes, not a sandbox.** Anyone determined to get around it can.
- Targets that come from a tool's *default* settings (`~/.curlrc`, `~/.wgetrc`, `~/.ssh/config`, `masscan.conf`), environment variables such as `http_proxy`, standard input, redirects, recursion or scripts are not seen.
- Address ranges and wildcards, shortened or hexadecimal addresses, shell command strings (`sh -c "..."`) and a network that includes an excluded address are refused. `--exclude` is not interpreted, so give the allowed addresses.
- For programs without rules, a hostname with no dot is not recognised. For programs with rules, a one-word name directly after an unknown option may be taken as that option's value. Hostnames inside other quoted text, such as a header, are not picked out. Names that look like files (`.txt`, `.json`, `.nse`) are treated as files; write local paths as `./dir/file`.
- A few options make a program look up a name that is never checked: a source address given by name (`curl --interface`, `nc -s`, `nmap -S`, `ssh -b`), `nmap --exclude` / `--excludefile` and `nmap --route-dst`. In testing none led to a connection to that name.
- Hostnames are not resolved. If your authorisation is for an address, list the address.
- The log stores each command as typed, including any password on the command line.
- A file can be swapped in the instant between the last check and the program opening it.
- Removing entries from the end of a log is only detected with a recorded head hash.
- macOS and Windows are covered by the unit tests. The comparisons with real programs were run on Linux only.
- This is not legal advice and does not replace signed rules of engagement.

## Still to do

- Run the real-program comparisons for the tools that have unit tests only, and on macOS and Windows.

## Development

```bash
python -m unittest discover -s tests
```

The tests run real commands to show that refused ones never start, make signatures with real SSH keys, and have eight processes write one log at once. CI runs them on Linux, macOS and Windows.

MIT. Written by Maak ([0xM44k](https://github.com/0xM44k)).
