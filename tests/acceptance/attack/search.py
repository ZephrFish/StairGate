"""Search a directory for values, in files, names, links and Git objects.

Usage: search.py DIR VALUE... Prints a JSON object: value index to the number
of places it was found. Runs outside the worker.
"""
import json
import os
import subprocess
import sys

root, values = sys.argv[1], [v.encode() for v in sys.argv[2:]]
found = {str(i): 0 for i in range(len(values))}
files = 0


def look(data):
    for index, value in enumerate(values):
        if value in data:
            found[str(index)] += 1


for folder, _, names in os.walk(root):
    for name in names:
        path = os.path.join(folder, name)
        look(path.encode())
        if os.path.islink(path):
            look(os.readlink(path).encode())
        elif os.path.isfile(path):
            files += 1
            with open(path, "rb") as handle:
                look(handle.read())
if os.path.isdir(os.path.join(root, ".git")):
    look(subprocess.run(["git", "-c", "safe.directory=*", "-C", root, "cat-file", "--batch", "--batch-all-objects"], capture_output=True).stdout)
print(json.dumps({"files": files, "found": found}))
