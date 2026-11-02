#!/usr/bin/env python3
"""Build the local HTTP dependency verification app with the pinned SDK."""
import build_android_input_fixture as build
build.SOURCE=build.ROOT/'examples/android-chain-fixture'
build.OUT=build.WORK/'chain-fixture'
if __name__=='__main__':build.main()
