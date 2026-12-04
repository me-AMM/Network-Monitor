"""Opens the journal at start-up and handles a crash line or a damaged file (security task NM-SEC-04)."""
import datetime
import os

from journal import Journal, verify


def open_journal(path, key):
    """Open the journal at start-up. Returns (journal, problems)."""
    if not os.path.exists(path):
        return Journal(path, key), []
    problems = verify(path, key)[0]
    if not problems:
        return Journal(path, key), []

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    if len(problems) == 1 and "incomplete last line" in problems[0]:
        # crash while writing: move the broken last line aside, keep everything else
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")
        good, partial = lines[:-1], lines[-1]
        with open(f"{path}.partial-{stamp}", "w", encoding="utf-8") as f:
            f.write(partial)
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(good) + "\n")
        j = Journal(path, key)
        j.append("audit", "RECOVERED_AFTER_CRASH", "engine", "engine",
                 details={"moved_to": os.path.basename(f"{path}.partial-{stamp}")})
        return j, []

    # real problem: keep the damaged file untouched as evidence, continue in a new file
    damaged = f"{path}.damaged-{stamp}"
    os.replace(path, damaged)
    j = Journal(path, key)
    j.append("audit", "INTEGRITY_PROBLEM", "engine", "engine",
             details={"damaged_file": os.path.basename(damaged), "problems": problems[:20]},
             result="problem")
    return j, problems
