"""Run with python benchmarks/scan.py [project] [repetitions]."""

import argparse
from pathlib import Path
from statistics import median
from time import perf_counter

from ragguard import RAGGuard
from ragguard.config import Settings


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("project", nargs="?", type=Path, default=Path("examples"))
    parser.add_argument("repetitions", nargs="?", type=int, default=5)
    args = parser.parse_args()
    if args.repetitions < 1:
        parser.error("repetitions must be positive")
    guard = RAGGuard(Settings(project=args.project))
    times = []
    for _ in range(args.repetitions):
        start = perf_counter()
        run = guard.scan()
        times.append(perf_counter() - start)
    print(f"{len(run.inventory.files)} files, median {median(times):.4f}s")


if __name__ == "__main__":
    main()
