"""Times Quick (or Deep) scans of your lab devices to choose scanner.MAX_PARALLEL.

    python benchmark.py                  uses the devices in devices.csv, Quick scans
    python benchmark.py deep             the same with Deep scans (much slower)
    python benchmark.py compare          Quick scan of 4.2.0, Quick scan now and UDP scan, one device at a time

It compares: 3 scans at a time, 6 at a time, 10 at a time, and one nmap run over all devices.
Only run it against devices and networks you own or have written permission to test.
Nothing is saved: the scan files go to a temporary folder that is deleted at the end.
"""
import os, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

import monitor, parser, scanner


def timed_parallel(devices, kind, workers, nmap, tmp, admin):
    def one(ip):
        out = os.path.join(tmp, f"{ip}_{workers}.xml")
        t = time.time()
        try:
            scanner.run_nmap(scanner.build_command(nmap, ip, kind, out, admin), scanner.TIMEOUT[kind])
        except subprocess.TimeoutExpired:
            pass
        return time.time() - t
    t = time.time()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        each = list(pool.map(one, [ip for _, ip in devices]))
    return time.time() - t, max(each), sum(each) / len(each)


def timed_single_run(devices, kind, nmap, tmp, admin):
    out = os.path.join(tmp, "all.xml")
    cmd = scanner.build_command(nmap, "X", kind, out, admin)
    cmd = cmd[:-1] + [ip for _, ip in devices]
    t = time.time()
    try:
        scanner.run_nmap(cmd, scanner.TIMEOUT[kind] * len(devices))
    except subprocess.TimeoutExpired:
        pass
    return time.time() - t


def compare(devices, nmap, tmp, admin):
    """What the extra ports cost. V420 = the options of version 4.2.0."""
    v420 = ["-sV", "--version-light", "--open", "--top-ports", "200", "-n", "--max-retries", "1", "--host-timeout", "90s", "-T4"]
    print(f"{'device':<20}{'Quick 4.2.0':>13}{'Quick now':>13}{'UDP':>13}")
    for name, ip in devices:
        out, times = os.path.join(tmp, "compare.xml"), []
        for cmd in ([nmap] + v420 + ["-oX", out, ip], scanner.build_command(nmap, ip, scanner.QUICK, out, admin),
                    scanner.build_command(nmap, ip, scanner.UDP, out, admin)):
            t = time.time()
            try:
                scanner.run_nmap(cmd, scanner.TIMEOUT[scanner.UDP])
                status = parser.parse_xml(out)["status"]
            except subprocess.TimeoutExpired:
                status = "stopped"
            times.append(f"{time.time() - t:.1f} s" + ("" if status == "ok" else f" {status}"))
        print(f"{name:<20}" + "".join(f"{t:>13}" for t in times))


def main():
    kind = scanner.DEEP if len(sys.argv) > 1 and sys.argv[1].lower() == "deep" else scanner.QUICK
    nmap = scanner.find_nmap()
    if not nmap:
        print("nmap is not installed. Install it from https://nmap.org/download first.")
        return
    devices = monitor.load_devices(monitor.CSV_FILE) if os.path.exists(monitor.CSV_FILE) else []
    if not devices:
        print("No devices in devices.csv. Add them in the app first.")
        return
    print(f"{kind} scan benchmark of {len(devices)} devices from devices.csv.")
    if input("Only scan devices you own or have written permission to test. Continue? (yes/no) ").strip().lower() != "yes":
        return
    admin = scanner.is_admin()
    tmp = tempfile.mkdtemp()
    try:
        if "compare" in sys.argv[1:]:
            compare(devices, nmap, tmp, admin)
            return
        for workers in (3, 6, 10):
            total, slowest, avg = timed_parallel(devices, kind, workers, nmap, tmp, admin)
            print(f"{workers:>2} at a time: all done in {total:6.1f} s   (slowest device {slowest:5.1f} s, average {avg:5.1f} s)")
        total = timed_single_run(devices, kind, nmap, tmp, admin)
        print(f"one nmap run : all done in {total:6.1f} s   (results only arrive at the very end)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nscanner.MAX_PARALLEL is {scanner.MAX_PARALLEL} now. Pick the smallest number that is close to the fastest time,\n"
          "and check the PC stayed usable while the test ran (Task Manager > CPU).")


if __name__ == "__main__":
    main()
