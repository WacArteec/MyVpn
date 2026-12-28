#!/usr/bin/env python3
"""Detect which images need a rebuild and which applications need a delivery.

The repository ships two components from one Go module: the panel (`web`) and
the node agent (`node`). Both commands compile into the same binary, so the
split is by code path, not by binary. The map below is a fact from the import
graph — `go list -deps` of the roots cmd/web.go and cmd/node.go — kept in sync
by `make components`/`make detect`; docs/operations.md explains which paths
belong where and how to add a node.

Nothing here runs checks: tests always run over the whole module. The script
only narrows the build/deploy matrix, and anything it cannot attribute rebuilds
everything, so a new package is never silently left out of a release.
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APPS_FILE = ROOT / ".ci" / "apps.json"

# Both images:
#  - сборка: go.mod/go.sum, Dockerfile, Makefile, скрипты CI;
#  - пакеты, которые линкуются в оба бинаря (cmd — один Go-пакет на оба
#    подкомандника, modules/setting и services/nodeapi — от них зависят и
#    панель, и агент);
#  - services/protocol: контракт панель↔агент (ServerSpec: Engine, ConfigBody,
#    Env, KeysFile, StatsAddr), который панель рендерит, а агент исполняет.
#    Агент не импортирует пакет, но правка драйвера меняет то, что он
#    запускает, — оставлять узел на старом теге нельзя.
SHARED_FILES = {
    "go.mod",
    "go.sum",
    "go.work",
    "go.work.sum",
    "Dockerfile",
    ".dockerignore",
    "Makefile",
    "main.go",
}
SHARED_DIRS = (
    ".ci/",
    ".forgejo/",
    "build/",  # go.mod движков olcrtc в образе узла и панели
    "cmd/",
    "modules/setting/",
    "services/nodeapi/",
    "services/protocol/",
)

# Component-specific code.
COMPONENTS = {
    "web": (
        "web/",  # шаблоны, статика, рендер
        "routers/",
        "models/",  # БД и миграции — только панель
        "services/auth/",
        "services/bot/",
        "services/subscription/",
        "modules/crypto/",
        "modules/ratelimit/",
    ),
    "node": (
        "services/agent/",  # супервизор движков, счётчики, спул, TLS
    ),
}

# Не влияет ни на один образ (README/доки не компилируются).
IGNORED = ("docs/", "README.md", ".gitignore", ".editorconfig")


def load_apps() -> dict[str, list[str]]:
    apps = json.loads(APPS_FILE.read_text())
    seen: dict[str, str] = {}
    for component, names in apps.items():
        if component not in COMPONENTS:
            sys.exit(f"{APPS_FILE}: unknown component {component!r}")
        for app in names:
            if app in seen:
                sys.exit(f"{APPS_FILE}: app {app!r} is listed twice ({seen[app]}, {component})")
            seen[app] = component
    return apps


def match(path: str, patterns: tuple[str, ...]) -> bool:
    return any(path == p.rstrip("/") or path.startswith(p) for p in patterns)


def attribute(path: str) -> frozenset[str]:
    """Components a changed path belongs to; every component when unsure."""
    every = frozenset(COMPONENTS)
    if match(path, tuple(SHARED_DIRS)) or path in SHARED_FILES:
        return every
    if match(path, IGNORED):
        return frozenset()
    for component, patterns in COMPONENTS.items():
        if match(path, patterns):
            return frozenset({component})
    print(f"warning: {path} is not in the component map, rebuilding everything", file=sys.stderr)
    return every


def detect(paths: list[str]) -> list[str]:
    touched: set[str] = set()
    for path in paths:
        touched |= attribute(path)
    return [name for name in COMPONENTS if name in touched]


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", str(ROOT), *args], text=True)


def has_commit(sha: str) -> bool:
    return subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True
    ).returncode == 0


def all_paths(head: str) -> list[str]:
    return git("ls-tree", "-r", "--name-only", "-z", head).split("\0")[:-1]


def changed_paths(event: str, before: str, base: str, head: str) -> list[str]:
    if event == "pull_request":
        # Сравниваем с точкой ветвления, а не с верхушкой целевой ветки:
        # иначе в diff попадут чужие коммиты master.
        before = git("merge-base", base, head).strip()
    elif event == "workflow_dispatch":
        # Ручной прогон проверяет последний коммит ветки.
        parents = git("rev-list", "--parents", "-n", "1", head).split()
        before = parents[1] if len(parents) > 1 else ""

    if not before or set(before) == {"0"}:
        return all_paths(head)
    if not has_commit(before):
        # Force-push: коммита before в репозитории нет, точный diff неизвестен —
        # пересобираем всё.
        print(f"warning: before commit {before} is missing, assuming full rebuild", file=sys.stderr)
        return all_paths(head)
    # --no-renames: переименование — это удаление плюс добавление, обе стороны
    # должны попасть в детект.
    return git("diff", "--name-only", "--no-renames", "-z", before, head).split("\0")[:-1]


def describe(apps: dict[str, list[str]], components: list[str]) -> tuple[list[str], list[str]]:
    images = [c for c in components if apps.get(c)]
    delivered = [app for c in images for app in apps[c]]
    return images, delivered


def print_map(apps: dict[str, list[str]]) -> None:
    print("components:")
    for component, patterns in COMPONENTS.items():
        names = ", ".join(apps.get(component, [])) or "-"
        print(f"  {component}: apps {names}")
        for pattern in patterns:
            print(f"    {pattern}")
    print("shared (rebuilds every component):")
    for name in sorted(SHARED_FILES):
        print(f"    {name}")
    for name in SHARED_DIRS:
        print(f"    {name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="print the component map and exit")
    parser.add_argument("--base", help="diff from this ref (local runs)")
    parser.add_argument("--head", help="diff to this ref (local runs)")
    args = parser.parse_args()

    apps = load_apps()
    if args.list:
        print_map(apps)
        return

    if args.base and args.head:
        head = git("rev-parse", args.head).strip()
        paths = changed_paths("push", git("rev-parse", args.base).strip(), "", head)
    else:
        head = os.environ.get("CI_HEAD_SHA") or git("rev-parse", "HEAD").strip()
        paths = changed_paths(
            os.environ.get("CI_EVENT_NAME", "workflow_dispatch"),
            os.environ.get("CI_BEFORE_SHA", ""),
            os.environ.get("CI_BASE_SHA", ""),
            head,
        )

    components = detect(paths)
    images, delivered = describe(apps, components)

    print(f"changed paths: {len(paths)}")
    for name in COMPONENTS:
        print(f"{name}: {'changed' if name in components else 'unchanged'}")
    print(f"images={json.dumps(images)}")
    print(f"apps={json.dumps(delivered)}")
    if delivered:
        print("deliveries (proposed by self-service, one PR per app):")
        for app in delivered:
            print(f"  deploy: vpn-prod-{app} {head[:12]}")

    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with Path(output).open("a") as stream:
            for name in COMPONENTS:
                stream.write(f"{name}={str(name in components).lower()}\n")
            stream.write(f"images={json.dumps(images)}\n")
            stream.write(f"apps={json.dumps(delivered)}\n")


if __name__ == "__main__":
    main()
