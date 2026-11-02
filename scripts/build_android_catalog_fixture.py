#!/usr/bin/env python3
"""Build the independent native catalog fixture with the pinned APK build path."""
import build_android_input_fixture as build
build.SOURCE=build.ROOT/'examples/android-catalog-fixture'
build.OUT=build.WORK/'catalog-fixture'
if __name__=='__main__':build.main()
