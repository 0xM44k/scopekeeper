# Changelog

## 0.7.0 — 2026-12
- `nmap --resume FILE` is followed instead of refused. scopekeeper reads the saved command the way nmap's own `--resume` code does (it takes the text after the first ` as: `, skips the program name, decodes XML entities in `-oX` files, and splits the words with nmap's quoting rules), then checks it like a typed command, so targets and `-iL` lists in it are checked. Only the form `nmap --resume FILE` is followed, since nmap itself stops when other options are added.
- A saved file is refused when nmap would stop on it, or would decode it in a way that cannot be relied on: unclosed quotes, no complete command line, more than 254 words, non-ASCII bytes in the command, or an XML entity other than `&lt; &gt; &amp; &quot; &apos; &#45;`.
- `tools/nmap_resume_check.py` compares the reader with the real nmap (7.94) under gdb. 16 saved files gave identical arguments, and 7 were refused. Linux only.

## 0.6.0 — 2026-11
Security fixes. In 0.5.0 these commands ran, beside one in-scope target, although something was never checked:

- `masscan --config FILE`, `--config=FILE`, `-cFILE`, and other spellings masscan accepts such as `--CONFIG:FILE` or `--includefile:FILE`: the targets in the file were not read.
- `dig` looks up a type or class word that follows `-t` or `-c`, as in `dig -t A host mx`. Those words are now checked as names.
- A target list read from a pipe or from `/dev/stdin` was used up by the check, so the tool did not receive what had been checked. Only ordinary files of at most 1 MiB are read now.

New:

- Signatures. `--sign-key` signs each log entry with the writer's SSH key, and `verify --allowed-signers` requires every entry to be signed by a key listed for its actor. Uses `ssh-keygen`; no new dependency.
- Several processes can write one log on Windows too. CI now runs the tests on Windows and macOS.
- `curl -K`, `wget --config` / `-e`, `masscan -c`, `dig -f` and the `-F` file of `ssh`, `scp` and `sftp` are followed when every line is understood, instead of always being refused.
- The log records the SHA-256 of each list and settings file that was read, and `run` refuses to start if one changed after it was checked.

Also: an entry is never appended onto an unfinished last line; characters a console cannot show are escaped; if a command ran and its exit entry cannot be written, the failure is reported. `verify --json` has new fields for signatures.

40 new tests (103 total).

## 0.5.0 — 2026-11
Security fixes. In earlier versions these commands ran, beside one in-scope target, and the real program then contacted or looked up a machine that was never checked:

- Target lists: `wget -i` / `--input-file` (also shortened or bundled, such as `-qiFILE`), `nmap --iL`, `masscan --includefile`.
- Settings files and start-up commands: `curl -K` / `--config`, `wget --config` / `-e`, `masscan -c` / `--resume`, `ssh -F`, `dig -f`.
- `ssh -o "ProxyJump host"`, `-o "HostName host"` and `-o ProxyCommand=…` written as one quoted value.
- One-word machine names: `curl -x` / `--url` / `--connect-to`, `nc -x`, and plain destinations for `curl`, `nmap`, `fping` and `dig`.
- One-word names given to `nmap -b` (also as `user:password@name:port`), `-sI` and `--dns-servers`.
- `nmap name/28` scanned the whole network around the name while only the name was checked.
- A word after an option that takes no value was not checked: `wget --backups name`, many `curl`, `wget` and `nmap` options and their shortened or `--no-` spellings, `fping -o`, `dig -i` / `-d` / `-n`.
- `traceroute -A` / `--as-path-lookups` also contacts an outside registry server. It is now refused.
- `nmap --iR=N`, which scans random internet addresses, passed.
- Other `nmap` spellings passed unchecked: a one-word FTP bounce host written against the letter (`-bserver`), a one-word decoy (`-D name`), which nmap looks up, the old `-i FILE` form of `-iL`, and shortened option names such as `--dns-serv name`.
- Decoys given by name are now refused even when the name is in scope.
- The same programs started under another installed name (`netcat`, `nc.openbsd`, `slogin`, `traceroute6`, `traceroute.db`, `ping4`, `ping6`, `inetutils-telnet` and others) got no tool rules, so the cases above passed under those names.
- `openssl s_client -connect` / `-proxy` / `-host` with a one-word name beside another target, and `hping3 -a` / `--spoof` with a one-word name, which hping3 looks up.

Commands that are now refused and ran before include `curl -x proxybox …`, `ssh shortname`, `nmap shortname`, `wget -e` with anything but `robots=on|off`, and `curl --expand-url`. Use full names or IP addresses.

Also fixed:

- Piping the output into a command that stops reading early, such as `head`, ended in a Python traceback. On Linux and macOS it now exits quietly with status 141.
- `check --log` records the entry before printing, and `run` reports a command ended by a signal as 128 plus the signal number.
- Packaging uses the current licence format (building from source needs setuptools 77 or newer). Tests now also run on Python 3.14.

15 new tests (63 total). Upgrading is recommended.

## 0.4.1 — 2026-11
Security fixes. In earlier versions these commands ran, beside one in-scope target, although another target was never checked:

- Shortened and hexadecimal IPv4 forms such as `10.1`, `192.168.257` or `0x08.8.8.8`.
- A domain made of hex letters followed by a slash and a number, such as `bad.de/1`.
- The second host or address in curl `--resolve` and `--connect-to` values.

Also: a URL with a backslash before the path is refused because programs disagree on which host it names, and control characters in targets are shown escaped.

6 new tests (48 total). Upgrading is recommended.

## 0.4.0 — 2026-11
Security fixes. In earlier versions these commands ran although a target was never checked:

- A CIDR containing an excluded address (for example `10.10.0.0/24` with `10.10.0.1` excluded) was reported in scope.
- Beside one in-scope target, these were skipped silently: `host/path` without a scheme, ranges and wildcards, comma octet lists, numeric or leading-zero addresses, `//host/share`, `-hHOST`, hostnames with underscores or international characters, `KEY=host`, shell command strings, and list files given as `--list=FILE` or `-iLFILE`.
- With `--allow-no-target` the time window was not applied.
- The test option `--at` let `run` execute and log outside the window. It now needs `--dry-run`, and cannot be combined with a log.

Also: `curl -L URL` is no longer mistaken for a list file; target list lines may hold several targets and comments; the Markdown report shows only the reasons for a refusal and keeps each entry on one line; an interrupted command is logged.

9 new tests (42 total). Upgrading is recommended.

## 0.3.0 — 2026-11
- Optional HMAC-SHA256 sealing of log entries: `keygen`, `--key-file` / `SCOPEKEEPER_KEY_FILE` on `check --log`, `run`, `note`, `verify` and `report`. A whole-file rewrite by someone without the key now fails verification.
- `verify` reports how many entries are sealed and whether the seals were checked.
- 9 new tests (33 total).

## 0.2.0 — 2026-10
Added `--json` output to `check` and `verify`, and `--format json` to `report`, so results can feed a CI gate without scraping text.

## 0.1.0 — 2026-10
Initial release. See the README for features and limits.
