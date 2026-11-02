#!/usr/bin/env python3
"""Build the local-only app-data persistence fixture with the pinned SDK."""
import build_android_input_fixture as build
build.SOURCE=build.ROOT/'examples/android-persistence-fixture'
build.OUT=build.WORK/'persistence-fixture'
if __name__=='__main__':build.main()
