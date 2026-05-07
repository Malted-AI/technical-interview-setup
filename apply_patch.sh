#!/bin/bash
set -e

git fetch origin
git reset --hard origin/main  # Reset to the base repository state
git clean -fd --exclude=interview.patch
git apply interview.patch
git add .
git commit -m "Apply interview patch"

# Clean database and patch files 
rm -f backend/db.sqlite3
rm -f interview.patch

echo "Patch applied successfully and database cleaned."