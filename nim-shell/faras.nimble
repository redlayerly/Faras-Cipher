# Package configuration for Faras Standard Edition

version       = "1.0.0"
author        = "Al-Hussein Ali Abdulsalam Al-Sahati"
description   = "Faras Cipher Standard - Hybrid Nim Shell"
license       = "MIT"
srcDir        = "src"

requires "nim >= 1.6.0"

bin = @["faras"]

task build, "Build the project":
  exec "nim c -d:release -o:bin/faras src/main.nim"

task buildDebug, "Build debug version":
  exec "nim c -o:bin/faras_debug src/main.nim"

task clean, "Clean build files":
  exec "rm -rf bin/"
  exec "rm -rf nimcache/"
