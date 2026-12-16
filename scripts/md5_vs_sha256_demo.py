"""Why the project hashes with SHA-256 and not MD5 (Member 4).

Run from the repository root:

    python -m scripts.md5_vs_sha256_demo

It shows:

1. A real MD5 collision: two different 128-byte inputs with the same MD5
   hash. This is the widely published example from the collision attack of
   Wang, Feng, Lai and Yu (2004). SHA-256 gives the two inputs different
   hashes.
2. What that breaks: a file check that compares MD5 hashes accepts a
   swapped file. The same check with hashing_module.hash_file (SHA-256)
   rejects it.
3. Speed: the two are timed side by side. On processors with SHA-256
   instructions, SHA-256 is the faster of the two; elsewhere MD5 may be.
   Either way both are fast enough here, so speed is no reason to accept
   MD5's broken collision resistance. No collision is known for SHA-256.

The script exits with status 1 if any outcome is not the expected one, so
it doubles as a test.
"""

import os
import sys
import tempfile
import time

from Crypto.Hash import MD5

from modules.hashing_module import hash_file, sha256

# Two different 128-byte blocks with the same MD5 hash (Wang et al., 2004).
COLLISION_A = bytes.fromhex(
    "d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f89"
    "55ad340609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5b"
    "d8823e3156348f5bae6dacd436c919c6dd53e2b487da03fd02396306d248cda0"
    "e99f33420f577ee8ce54b67080a80d1ec69821bcb6a8839396f9652b6ff72a70"
)
COLLISION_B = bytes.fromhex(
    "d131dd02c5e6eec4693d9a0698aff95c2fcab50712467eab4004583eb8fb7f89"
    "55ad340609f4b30283e4888325f1415a085125e8f7cdc99fd91dbd7280373c5b"
    "d8823e3156348f5bae6dacd436c919c6dd53e23487da03fd02396306d248cda0"
    "e99f33420f577ee8ce54b67080280d1ec69821bcb6a8839396f965ab6ff72a70"
)

_failures = []


def md5(data):
    return MD5.new(data).hexdigest()


def md5_file(path):
    digest = MD5.new()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _report(label, actual, expected):
    """Print one outcome and remember it if it was not the expected one."""
    ok = actual == expected
    mark = "ok  " if ok else "FAIL"
    print(f"  [{mark}] {label:<52} {'YES' if actual else 'NO'}")
    if not ok:
        _failures.append(label)


def demo_collision():
    print("1. A known MD5 collision")
    differing = sum(x != y for x, y in zip(COLLISION_A, COLLISION_B, strict=True))
    print(f"  Two {len(COLLISION_A)}-byte inputs that differ in {differing} bytes.")
    print(f"  MD5     A: {md5(COLLISION_A)}")
    print(f"  MD5     B: {md5(COLLISION_B)}")
    print(f"  SHA-256 A: {sha256(COLLISION_A)}")
    print(f"  SHA-256 B: {sha256(COLLISION_B)}")
    _report("inputs are different", COLLISION_A != COLLISION_B, True)
    _report("MD5 hashes are the same (collision)",
            md5(COLLISION_A) == md5(COLLISION_B), True)
    _report("SHA-256 hashes are the same",
            sha256(COLLISION_A) == sha256(COLLISION_B), False)
    print()


def demo_file_swap():
    print("2. Swapping a file for its collision twin")
    # The collision survives any shared suffix appended to both blocks,
    # so the two files can carry the same readable content after it.
    suffix = b"\nInvoice 2026-114: pay 1,000 EGP to the supplier.\n"
    with tempfile.TemporaryDirectory() as folder:
        original = os.path.join(folder, "original.bin")
        swapped = os.path.join(folder, "swapped.bin")
        with open(original, "wb") as handle:
            handle.write(COLLISION_A + suffix)
        with open(swapped, "wb") as handle:
            handle.write(COLLISION_B + suffix)

        recorded_md5 = md5_file(original)
        recorded_sha256 = hash_file(original)
        print("  The original's hash is recorded, then the file is swapped.")
        _report("MD5 check accepts the swapped file",
                md5_file(swapped) == recorded_md5, True)
        _report("SHA-256 check (hash_file) accepts the swapped file",
                hash_file(swapped) == recorded_sha256, False)
    print()


def demo_speed(size=4 * 1024 * 1024, repeats=5):
    print("3. Speed is not a reason to use MD5")
    data = os.urandom(size)

    def best_time(func):
        times = []
        for _ in range(repeats):
            start = time.perf_counter()
            func(data)
            times.append(time.perf_counter() - start)
        return min(times)

    md5_seconds = best_time(md5)
    sha_seconds = best_time(sha256)
    mb = size / (1024 * 1024)
    print(f"  {mb:.0f} MB: MD5 {mb / md5_seconds:,.0f} MB/s, "
          f"SHA-256 {mb / sha_seconds:,.0f} MB/s.")
    faster = "SHA-256" if sha_seconds < md5_seconds else "MD5"
    ratio = max(md5_seconds, sha_seconds) / min(md5_seconds, sha_seconds)
    print(f"  {faster} is {ratio:.1f}x faster on this machine. Both are fast "
          "enough for this app;")
    print("  only SHA-256 is still collision resistant.")
    print()


def main():
    _failures.clear()
    print("MD5 against SHA-256\n")
    demo_collision()
    demo_file_swap()
    demo_speed()
    if _failures:
        print(f"{len(_failures)} unexpected outcome(s): {', '.join(_failures)}")
        return 1
    print("MD5 accepted a forged input; SHA-256 rejected it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
