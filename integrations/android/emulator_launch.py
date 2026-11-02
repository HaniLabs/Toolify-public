#!/usr/bin/env python3
"""Remove Cua 0.9.1's unauthenticated gRPC override; retain local JWT defaults.

Cua continues to own AVD creation, emulator lifecycle and ADB interaction.
"""
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]


def guarded_arguments(arguments):
    result = []
    index = 0
    while index < len(arguments):
        value = arguments[index]
        if value == '-grpc':
            if (index + 1 >= len(arguments) or not arguments[index + 1].isdigit()
                    or not 1 <= int(arguments[index + 1]) <= 65535):
                raise ValueError('Invalid emulator gRPC argument')
            index += 2
            continue
        if value.startswith('-grpc'):
            raise ValueError('This adapter does not expose emulator gRPC')
        result.append(value)
        index += 1
    return [*result, '-grpc-use-jwt']


if __name__ == '__main__':
    binary = ROOT / 'work/android/sdk/emulator/emulator'
    log = ROOT / 'work/android/emulator.log'
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(fd, 1)
    os.dup2(fd, 2)
    os.close(fd)
    os.execv(str(binary), [str(binary), *guarded_arguments(sys.argv[1:])])
