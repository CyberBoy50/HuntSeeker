---
id: HS-SK-10
name: Local file inclusion / path traversal
class: lfi
cwe: CWE-22
---

# Local file inclusion / path traversal

## Purpose
Detect path traversal where a file parameter reaches the filesystem.

## When to use
File download/view parameters, ?page=, ?file=, language/theme selectors.

## Steps
1. Try ../ traversal with a marker file you created in the lab.
2. Try absolute paths and null-byte / encoding tricks.
3. Confirm the file content returned is the file you asked for.
4. Never read real system files outside your own lab.

## Validation
Contents of a file outside the intended directory returned in the response.

## Fix guidance
Allow-list file names, resolve paths inside a base directory, reject separators.
