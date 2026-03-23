# Faras Cipher: Build and Deployment Guide

This guide provides technical instructions for compiling the Faras Cipher Standard Hybrid Edition and linking the high-performance Rust core with the Nim command-line interface.

## Prerequisites

Ensure your development environment meets the following requirements:

- Rust: version 1.70.0 or higher
- Nim: version 1.6.0 or higher
- C Compiler: GCC (Linux/MinGW) or Clang
- Cargo: Rust package manager (included with Rust)

## Standard Build Process

The project follows a modular build system where the core engine is compiled first, followed by the CLI wrapper.

### 1. Compile the Rust Core Engine
Navigate to the `rust-core` directory and build the library in release mode for maximum performance:

```bash
cd rust-core
cargo build --release
```

**Output Artifacts:**
- Windows: `faras_core.dll` and `faras_core.lib`
- Linux: `libfaras_core.so` and `libfaras_core.a`
- macOS: `libfaras_core.dylib`

### 2. Compile the Nim CLI Wrapper
Return to the project root and enter the `nim-shell` directory to build the executable:

```bash
cd ../nim-shell
nimble build
```

The resulting `faras` (or `faras.exe`) binary will be located in the `bin/` directory.

---

## Technical Linking Specifications

### Static Linking (Recommended)
For distributing a single standalone binary without external dependencies, use static linking:

```bash
# Example for Linux/Unix
cd nim-shell
nim c -d:release --passL:"-L../rust-core/target/release" --passL:"-lfaras_core" --passL:"-static" -o:bin/faras src/main.nim
```

### Dynamic Linking (Development)
For faster iteration during development, use dynamic linking:

```bash
cd nim-shell
nim c -d:release --passL:"-L../rust-core/target/release" --passL:"-lfaras_core" -o:bin/faras src/main.nim
```

> [!NOTE]
> On Linux, you may need to export the library path:
> `export LD_LIBRARY_PATH="../rust-core/target/release:$LD_LIBRARY_PATH"`

---

## API and FFI Reference

The Rust core exposes a C-ABI compatible interface for external integration:

```c
// Context Initialization
FarasContext* faras_context_new(const uint8_t* key, int key_len);
void faras_context_free(FarasContext* ctx);

// Core Block Primitives
int faras_encrypt_block(FarasContext* ctx, const uint8_t* plaintext, uint8_t* ciphertext);
int faras_decrypt_block(FarasContext* ctx, const uint8_t* ciphertext, uint8_t* plaintext);

// Cipher Block Chaining (CBC) Mode
int faras_cbc_encrypt(FarasContext* ctx, const uint8_t* pt, int pt_len, const uint8_t* iv, uint8_t* ct, int* ct_len);
```

---

## Verification and Testing

To ensure the integrity of the build, run the integrated test suites:

```bash
# Verify Rust Core Engine
cd rust-core
cargo test

# Verify Nim Shell Integration
cd ../nim-shell
nimble test
```

## Cross-Platform Deployment

Faras supports compilation for various architectures:

- **ARM/Embedded**: `cargo build --release --target arm-unknown-linux-gnueabihf`
- **Windows (from Linux)**: `cargo build --release --target x86_64-pc-windows-gnu`

---

© 2026 Al-Hussein Ali Abdulsalam Al-Sahati. All rights reserved.
For enterprise support, contact: alhussein.ali@redlayer.ly
