---
id: HS-SK-11
name: Unrestricted file upload
class: file-upload
cwe: CWE-434
---

# Unrestricted file upload

## Purpose
Detect file-upload flaws: dangerous types accepted, executed, or served unsafely.

## When to use
Avatar, document, attachment and import upload features.

## Steps
1. Upload a harmless text file and note where it is stored and served.
2. Try double extensions (file.php.jpg), case tricks, and content-type spoofing.
3. Check whether uploaded files are executed or served with a dangerous content type.
4. Never upload a real shell — a marker file that proves execution path is enough.

## Validation
An uploaded file with a dangerous extension is stored and reachable, or its content type allows script execution.

## Fix guidance
Allow-list extensions and content types, rename files, store outside the web root, serve with safe headers.
