#!/bin/bash
set -e
/usr/sbin/sshd -e -o LogLevel=VERBOSE &
exec python app.py
