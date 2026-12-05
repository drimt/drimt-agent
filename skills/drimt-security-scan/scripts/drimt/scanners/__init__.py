from . import cloud, code, dependencies, docker, github_actions, kubernetes, secrets

ALL_SCANNERS = [
    ("secrets", secrets.scan),
    ("docker", docker.scan),
    ("kubernetes", kubernetes.scan),
    ("terraform", cloud.scan_terraform),
    ("cloudformation", cloud.scan_cloudformation),
    ("github-actions", github_actions.scan),
    ("dependencies", dependencies.scan),
    ("code", code.scan),
]
SCANNER_NAMES = [n for n, _ in ALL_SCANNERS]
