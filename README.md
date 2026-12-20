# Python Password Checker

A small command-line tool that rates how strong a password is and generates secure random passwords. Nothing is stored, logged or sent anywhere.

## Features
- check: hidden-input strength rating (Very weak to Very strong) with specific advice
- Entropy estimate based on length and the character types used
- Rejects well-known common passwords
- generate: random passwords from the secrets module with at least one lowercase, uppercase, digit and symbol
- Built-in self-test, no external libraries

## How to run
Needs Python 3.8 or newer.

~~~
python password_checker.py check
python password_checker.py generate 20
python password_checker.py selftest
~~~

## Notes
The strength score is a simple estimate for learning purposes. It is not a substitute for a password manager, and it cannot know whether a password has appeared in a data breach.
