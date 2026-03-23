# Building Faras Cipher Standard - Hybrid Edition

This document explains how to build and link the Rust core library with the Nim shell.

## Prerequisites

- **Rust**: 1.70 or later
- **Nim**: 1.6.0 or later
- **C compiler**: GCC or Clang

## Build Steps

### Step 1: Build the Rust Core Library

```bash
cd rust-core
cargo build --release
```

This will create:
- `libfaras_core.a` (static library)
- `libfaras_core.so` (shared library on Linux)
- `faras_core.dll` (shared library on Windows)
- `libfaras_core.dylib` (shared library on macOS)

### Step 2: Build the Nim Shell

```bash
cd ../nim-shell
nimble build
```

This will create the `faras` executable in the `bin/` directory.

### Alternative: Manual Build

If you prefer manual compilation:

```bash
# Build Rust library
cd rust-core
cargo build --release

# Build Nim (Linux)
cd ../nim-shell
nim c -d:release \
  --passL:"-L../rust-core/target/release" \
  --passL:"-lfaras_core" \
  -o:bin/faras \
  src/main.nim

# Build Nim (Windows)
nim c -d:release \
  --passL:"/LIBPATH:../rust-core/target/release" \
  --passL:"faras_core.lib" \
  -o:bin/faras.exe \
  src/main.nim
```

## Linking Methods

### Static Linking (Recommended for Distribution)

Static linking embeds the Rust library into the Nim executable:

```bash
# Linux
nim c -d:release \
  --passL:"-L../rust-core/target/release" \
  --passL:"-lfaras_core" \
  --passL:"-static" \
  -o:bin/faras \
  src/main.nim

# Result: Single executable with no dependencies
```

### Dynamic Linking (Development)

Dynamic linking is easier for development:

```bash
nim c -d:release \
  --passL:"-L../rust-core/target/release" \
  --passL:"-lfaras_core" \
  -o:bin/faras \
  src/main.nim

# Note: libfaras_core.so must be in LD_LIBRARY_PATH
export LD_LIBRARY_PATH="../rust-core/target/release:$LD_LIBRARY_PATH"
```

## Project Structure

```
Faras_Standard_Hybrid_v1.0/
├── rust-core/              # Rust encryption engine
│   ├── Cargo.toml
│   └── src/
│       └── lib.rs          # C-ABI exports
├── nim-shell/              # Nim CLI wrapper
│   ├── faras.nimble
│   └── src/
│       └── main.nim        # CLI application
├── build.md                # This file
└── README.md
```

## FFI Interface

The Rust core exposes a C-compatible API:

```c
// Context management
FarasContext* faras_context_new(const uint8_t* key, int key_len);
void faras_context_free(FarasContext* ctx);

// Block operations
int faras_encrypt_block(FarasContext* ctx, 
                        const uint8_t* plaintext, 
                        uint8_t* ciphertext);
int faras_decrypt_block(FarasContext* ctx,
                        const uint8_t* ciphertext,
                        uint8_t* plaintext);

// CBC mode
int faras_cbc_encrypt(FarasContext* ctx,
                      const uint8_t* plaintext, int plaintext_len,
                      const uint8_t* iv,
                      uint8_t* ciphertext, int* ciphertext_len);
int faras_cbc_decrypt(FarasContext* ctx,
                      const uint8_t* ciphertext, int ciphertext_len,
                      const uint8_t* iv,
                      uint8_t* plaintext, int* plaintext_len);

// Utility
const char* faras_version();
int faras_block_size();
```

## Testing

```bash
# Test Rust core
cd rust-core
cargo test

# Test Nim shell
cd ../nim-shell
nimble test

# Manual test
./bin/faras encrypt-text "Hello World" -k mypassword
```

## Troubleshooting

### "Library not found" error

```bash
# Set library path
export LD_LIBRARY_PATH="../rust-core/target/release:$LD_LIBRARY_PATH"

# Or copy library to system path
sudo cp ../rust-core/target/release/libfaras_core.so /usr/local/lib/
sudo ldconfig
```

### "Symbol not found" error

Make sure the Rust library was built with `crate-type = ["staticlib", "cdylib"]` in Cargo.toml.

### Cross-compilation

For cross-compiling to different platforms:

```bash
# Build for ARM (Raspberry Pi)
rustup target add arm-unknown-linux-gnueabihf
cargo build --release --target arm-unknown-linux-gnueabihf

# Build for Windows from Linux
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

## Performance

Expected performance on modern hardware:
- Encryption: ~200 MB/s
- Decryption: ~200 MB/s
- Key setup: ~50,000 ops/s

## License

MIT License - See LICENSE file for details.
