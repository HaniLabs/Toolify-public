#!/usr/bin/env python3
"""Build the controlled private-process logging fixture with the pinned SDK."""
import build_android_input_fixture as build
build.SOURCE=build.ROOT/'examples/android-helper-fixture'
build.OUT=build.WORK/'helper-fixture'
if __name__=='__main__':build.main()
