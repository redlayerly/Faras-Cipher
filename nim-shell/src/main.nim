## Faras Cipher - Standard Edition
## 
## Command Line Interface for Faras Cipher encryption
## 
## Usage:
##   faras encrypt <file> -k <key> [-o output]
##   faras decrypt <file> -k <key> [-o output]
##   faras encrypt-text <text> -k <key>
##   faras version

import std/os
import std/strutils
import std/parseopt
import std/terminal

# FFI bindings to Rust core library
{.passL: "-L../rust-core/target/release -lfaras_core".}

type
  FarasContext = pointer

# FFI function declarations
proc faras_context_new(key: cstring, keyLen: cint): FarasContext 
  {.importc, cdecl.}
proc faras_context_free(ctx: FarasContext) 
  {.importc, cdecl.}
proc faras_version(): cstring 
  {.importc, cdecl.}
proc faras_block_size(): cint 
  {.importc, cdecl.}
proc faras_cbc_encrypt(ctx: FarasContext, 
                      plaintext: cstring, plaintextLen: cint,
                      iv: cstring, ciphertext: cstring, 
                      ciphertextLen: ptr cint): cint 
  {.importc, cdecl.}
proc faras_cbc_decrypt(ctx: FarasContext,
                      ciphertext: cstring, ciphertextLen: cint,
                      iv: cstring, plaintext: cstring,
                      plaintextLen: ptr cint): cint
  {.importc, cdecl.}

# Helper functions
proc getVersion(): string =
  result = $faras_version()

proc getBlockSize(): int =
  result = faras_block_size()

proc createCipher(key: string): FarasContext =
  result = faras_context_new(cstring(key), cint(key.len))
  if result.isNil:
    raise newException(ValueError, "Failed to create cipher context")

proc freeCipher(ctx: FarasContext) =
  if not ctx.isNil:
    faras_context_free(ctx)

proc encryptData(ctx: FarasContext, plaintext: string, iv: string): string =
  if iv.len != 8:
    raise newException(ValueError, "IV must be exactly 8 bytes")
  
  var ctLen: cint = 0
  
  # First call to get output size
  discard faras_cbc_encrypt(ctx, cstring(plaintext), cint(plaintext.len),
                            cstring(iv), nil, addr ctLen)
  
  # Allocate output buffer
  result = newString(ctLen)
  
  # Second call to get encrypted data
  let ret = faras_cbc_encrypt(ctx, cstring(plaintext), cint(plaintext.len),
                              cstring(iv), cstring(result), addr ctLen)
  if ret != 0:
    raise newException(ValueError, "Encryption failed")

proc decryptData(ctx: FarasContext, ciphertext: string, iv: string): string =
  if iv.len != 8:
    raise newException(ValueError, "IV must be exactly 8 bytes")
  
  var ptLen: cint = 0
  
  # First call to get output size
  discard faras_cbc_decrypt(ctx, cstring(ciphertext), cint(ciphertext.len),
                            cstring(iv), nil, addr ptLen)
  
  # Allocate output buffer
  result = newString(ptLen)
  
  # Second call to get decrypted data
  let ret = faras_cbc_decrypt(ctx, cstring(ciphertext), cint(ciphertext.len),
                              cstring(iv), cstring(result), addr ptLen)
  if ret != 0:
    raise newException(ValueError, "Decryption failed")

proc toHex(s: string): string =
  const hexChars = "0123456789ABCDEF"
  result = newString(s.len * 2)
  for i, c in s:
    result[i * 2] = hexChars[c.int shr 4]
    result[i * 2 + 1] = hexChars[c.int and 0xF]

proc encryptFile(inputPath, outputPath, key: string) =
  echo "Encrypting: ", inputPath
  
  let plaintext = readFile(inputPath)
  let iv = "FARASIV!"  # In production, use random IV
  
  let ctx = createCipher(key)
  defer: freeCipher(ctx)
  
  let ciphertext = encryptData(ctx, plaintext, iv)
  
  # Write output: IV + ciphertext
  var output = iv & ciphertext
  writeFile(outputPath, output)
  echo "Encrypted to: ", outputPath
  echo "Size: ", plaintext.len, " -> ", output.len, " bytes"

proc decryptFile(inputPath, outputPath, key: string) =
  echo "Decrypting: ", inputPath
  
  let data = readFile(inputPath)
  
  if data.len < 8:
    raise newException(ValueError, "File too small")
  
  let iv = data[0..7]
  let ciphertext = data[8..^1]
  
  let ctx = createCipher(key)
  defer: freeCipher(ctx)
  
  let plaintext = decryptData(ctx, ciphertext, iv)
  
  writeFile(outputPath, plaintext)
  echo "Decrypted to: ", outputPath
  echo "Size: ", data.len, " -> ", plaintext.len, " bytes"

proc encryptText(text, key: string) =
  let iv = "FARASIV!"
  
  let ctx = createCipher(key)
  defer: freeCipher(ctx)
  
  let ciphertext = encryptData(ctx, text, iv)
  
  echo "Plaintext: ", text
  echo "Encrypted (hex): ", ciphertext.toHex()

proc printHelp() =
  echo """
Faras Cipher - Standard Edition v1.0
====================================

Usage:
  faras encrypt <file> -k <key> [-o output]
  faras decrypt <file> -k <key> [-o output]
  faras encrypt-text <text> -k <key>
  faras version
  faras help

Commands:
  encrypt       Encrypt a file
  decrypt       Decrypt a file
  encrypt-text  Encrypt text and display result
  version       Show version information
  help          Show this help message

Options:
  -k, --key     Encryption key (required)
  -o, --output  Output file path

Examples:
  faras encrypt secret.txt -k mypassword -o secret.enc
  faras decrypt secret.enc -k mypassword -o secret.txt
  faras encrypt-text "Hello World" -k mypassword

Author: Al-Hussein Ali Abdulsalam Al-Sahati
Email: al-hussein_saeid@redlayer.ly
"""

proc main() =
  var
    command = ""
    inputFile = ""
    outputFile = ""
    key = ""
    text = ""
  
  var p = initOptParser()
  
  for kind, keyVal, val in p.getopt():
    case kind
    of cmdArgument:
      if command == "":
        command = keyVal
      elif inputFile == "":
        inputFile = keyVal
      elif command == "encrypt-text":
        text = keyVal
    of cmdLongOption, cmdShortOption:
      case keyVal
      of "k", "key":
        key = val
      of "o", "output":
        outputFile = val
      of "h", "help":
        printHelp()
        return
    of cmdEnd:
      discard
  
  try:
    case command
    of "encrypt":
      if inputFile == "" or key == "":
        echo "Error: Missing file or key"
        printHelp()
        return
      if outputFile == "":
        outputFile = inputFile & ".enc"
      encryptFile(inputFile, outputFile, key)
    
    of "decrypt":
      if inputFile == "" or key == "":
        echo "Error: Missing file or key"
        printHelp()
        return
      if outputFile == "":
        outputFile = inputFile & ".dec"
      decryptFile(inputFile, outputFile, key)
    
    of "encrypt-text":
      if text == "" or key == "":
        echo "Error: Missing text or key"
        printHelp()
        return
      encryptText(text, key)
    
    of "version":
      echo "Faras Cipher Standard v1.0.0"
      echo "Core: ", getVersion()
      echo "Block size: ", getBlockSize(), " bytes"
    
    of "help", "":
      printHelp()
    
    else:
      echo "Unknown command: ", command
      printHelp()
  
  except Exception as e:
    styledWriteLine(stderr, fgRed, "Error: ", e.msg)
    quit(1)

when isMainModule:
  main()
