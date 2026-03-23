<div align="center">
  <img src="assets/faras_cipher.png" alt="Faras Cipher Hero" width="800">
  <h1>Faras Cipher: Knight's Tour Symmetric Encryption Engine</h1>
</div>

<br/>

Faras (Arabic for Knight) is a symmetric-key block cipher based on the mathematical principles of the Knight's Tour problem and Warnsdorff's Rule. It employs a hybrid architecture, combining a high-performance Rust core with a versatile Nim shell, to provide a unique approach to block-level security.

> [!TIP]
> **Elevate Your Infrastructure with Faras Pro**
> While the Standard Edition is an open-source cryptographic research engine, **Faras Pro Enterprise** is engineered for deep-scale industrial security, 6G/V2X clusters, and high-performance financial transactions. **[Request a technical demo](mailto:alhussein.ali@redlayer.ly)** for the Multi-Knight high-speed engine.

## Technical Innovation: Knight's Tour Dynamics

Traditional ciphers often rely on static permutation boxes. Faras introduces a dynamic, key-dependent bit permutation system modeled after the movement of a chess knight on an 8x8 grid.

### Core Principles
1.  Bit-Level Shuffling: Each 64-bit block is processed as an 8x8 chessboard.
2.  Warnsdorff's Heuristic: The encryption path is generated dynamically using Warnsdorff's Rule, seeded by the encryption key. This ensures the permutation pattern is unique to each key.
3.  AES-Standard S-Boxes: Incorporates industry-standard substitution tables to ensure a solid cryptographic foundation.
4.  16-Round Diffusion: Provides consistent avalanche effects and resistance to linear cryptanalysis.

## Architecture Overview

Faras utilizes a dual-stack architecture for optimal system performance:
-   Rust Core: Manages cryptographic primitives, bitboard operations, and memory-safe execution.
-   Nim Shell: Provides an ergonomic Command Line Interface (CLI) and Foreign Function Interface (FFI) wrapper.

## Project Editions and Roadmap

Different editions of Faras are designed to meet specific security and performance requirements:

| Feature | Standard Edition | Pro Edition | Enterprise Edition |
| :--- | :--- | :--- | :--- |
| Permutation | Single Knight's Path | Multi-Knight (4 Paths) | Customized High-Depth |
| Encryption Modes | CBC and PKCS#7 | GCM, CTR, and CBC | PCI-DSS Compliant GCM |
| Authentication | Basic Confidentiality | AEAD (Auth. Tag) | Full Integrity Verification |
| Hardening | Research Level | Constant-Time Execution | Anti-Side-Channel (FIPS) |
| Acceleration | Software-based | SIMD (AVX2/NEON) | Hardware-level SIMD |
| Use Case | Research and Education | Network and 6G/V2X | Banking and Infrastructure |
| Licensing | MIT License | Proprietary | Proprietary |

## Quick Start Guide

### System Requirements
-   Rust: Version 1.70 or higher
-   Nim: Version 1.6.0 or higher
-   C Compiler: GCC or Clang

### Build Instructions
```bash
# Build the Rust core engine
cd rust-core
cargo build --release

# Build the Nim CLI application
cd ../nim-shell
nimble build
```

### Basic Commands
```bash
# Encrypt a file
./bin/faras encrypt secret.txt -k "your-secret-key" -o secret.enc

# Decrypt a file
./bin/faras decrypt secret.enc -k "your-secret-key" -o secret.txt

# Encrypt text string
./bin/faras encrypt-text "Protect this message" -k "secure-pass"
```

## Commercial Licensing and Support

The Pro and Enterprise editions include advanced features such as SIMD acceleration and authenticated encryption modes. For licensing inquiries or enterprise deployment support:

Email: alhussein.ali@redlayer.ly
Organization: RedLayer.ly

## Copyright and Legal Information

Author: Al-Hussein Ali Abdulsalam Al-Sahati
Copyright © 2026. All Rights Reserved.
Organization: RedLayer LCC.

Note: The Standard Edition is a research algorithm intended for educational and academic purposes. For enterprise-grade security or industrial infrastructure, please contact the author regarding the Enterprise Edition.
