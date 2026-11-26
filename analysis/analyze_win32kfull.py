"""Static check of win32kfull.sys builds for the Token reference leak.

For each requested build the matching binary is downloaded from the Microsoft
public symbol server (ids come from Winbindex), disassembled offline with cdb
using the public PDB, and checked for:

  * CForegroundLaunch::_CheckAllowForeground: calls to PsReferencePrimaryToken
    versus calls that release it (PsDereferencePrimaryToken / ObfDereferenceObject)
  * LoadCPUserPreferences: unconditional store of 0x7FFFFFFF

Nothing is loaded or executed; no administrator rights are needed.

  python -I analyze_win32kfull.py --work <dir> --cdb <path to cdb.exe> 8655 9974 10075
  python -I analyze_win32kfull.py --work <dir> --cdb <cdb> --file C:\\Windows\\System32\\win32kfull.sys
"""
import argparse, gzip, json, os, re, shutil, subprocess, sys, urllib.request

INDEX = "https://winbindex.m417z.com/data/by_filename_compressed/win32kfull.sys.json.gz"
SYMBOLS = "https://msdl.microsoft.com/download/symbols"
AGENT = {"User-Agent": "windows-token-leak-analysis"}
RELEASE = re.compile(r"call\s.*(PsDereferencePrimaryToken|ObfDereferenceObject|ObDereferenceObject)")


def fetch(url, path):
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=180) as r, open(path + ".part", "wb") as f:
            shutil.copyfileobj(r, f)
        os.replace(path + ".part", path)
    return path


def builds(work):
    data = json.load(gzip.open(fetch(INDEX, os.path.join(work, "win32kfull.json.gz"))))
    out = {}
    for item in data.values():
        info = item.get("fileInfo", {})
        parts = info.get("version", "").split(" ")[0].split(".")
        if info.get("machineType") != 34404 or "virtualSize" not in info or len(parts) != 4 or parts[2] != "26100":
            continue
        kbs = sorted({k for v in item.get("windowsVersions", {}).values() for k in v})
        out[int(parts[3])] = ("%08X%x" % (info["timestamp"], info["virtualSize"]), kbs)
    return out


def disassemble(cdb, binary, work):
    symbols = "srv*%s*%s" % (os.path.join(work, "sym"), SYMBOLS)
    script = (".reload /f; .echo @@FG; uf win32kfull!CForegroundLaunch::_CheckAllowForeground; "
              ".echo @@PREF; uf win32kfull!LoadCPUserPreferences; .echo @@END; q")
    text = subprocess.run([cdb, "-z", binary, "-y", symbols, "-c", script], capture_output=True,
                          text=True, errors="replace", timeout=900).stdout

    def section(a, b):
        m = re.search(r"^%s\s*$(.*?)^%s\s*$" % (a, b), text, re.S | re.M)
        return m.group(1) if m else ""

    return section("@@FG", "@@PREF"), section("@@PREF", "@@END")


def verdict(fg, pref):
    if "_CheckAllowForeground" not in fg:
        return "function not found (older design or symbols missing)"
    refs = len(re.findall(r"call\s.*PsReferencePrimaryToken", fg))
    releases = len(RELEASE.findall(fg))
    forced = "yes" if re.search(r",7FFFFFFFh", pref, re.I) else "no"
    if refs == 0:
        state = "no token reference taken"
    elif releases == 0:
        state = "LEAKS (reference never released)"
    else:
        state = "releases the reference"
    return "refs=%d releases=%d forces_INT_MAX=%s -> %s" % (refs, releases, forced, state)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--cdb", required=True)
    ap.add_argument("--file", help="analyse a local win32kfull.sys instead")
    ap.add_argument("revisions", nargs="*", type=int, help="26100.<revision>")
    a = ap.parse_args()
    work = os.path.abspath(a.work)
    jobs = []
    if a.file:
        target = os.path.join(work, "local", "win32kfull.sys")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copyfile(a.file, target)
        jobs.append(("local file", target, ""))
    if a.revisions:
        table = builds(work)
        for rev in a.revisions:
            if rev not in table:
                print("26100.%d: not in index" % rev)
                continue
            ident, kbs = table[rev]
            path = fetch("%s/win32kfull.sys/%s/win32kfull.sys" % (SYMBOLS, ident),
                         os.path.join(work, str(rev), "win32kfull.sys"))
            jobs.append(("26100.%d" % rev, path, ",".join(kbs[:3])))
    for name, path, kb in jobs:
        fg, pref = disassemble(a.cdb, path, work)
        os.makedirs(os.path.join(work, "asm"), exist_ok=True)
        with open(os.path.join(work, "asm", name.replace(" ", "_") + ".txt"), "w", encoding="utf-8") as f:
            f.write(fg + "\n; ---- LoadCPUserPreferences\n" + pref)
        print("%-14s %-22s %s" % (name, kb, verdict(fg, pref)), flush=True)


if __name__ == "__main__":
    sys.exit(main())
