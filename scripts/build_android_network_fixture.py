#!/usr/bin/env python3
"""Build the local network/proxy verification app with the pinned SDK."""
import build_android_input_fixture as build
build.SOURCE=build.ROOT/'examples/android-network-fixture'
build.OUT=build.WORK/'network-fixture'
if __name__=='__main__':build.main()
