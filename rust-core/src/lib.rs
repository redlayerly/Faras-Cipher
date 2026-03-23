//! Faras Cipher Core - Standard Edition
//! 
//! C-ABI Compatible Library for FFI integration with Nim
//! 
//! # Safety
//! All FFI functions are designed to be called from Nim
//! with proper memory management on both sides.

use std::ffi::{c_int, c_uchar, c_ulonglong, c_void};
use std::ptr;

mod cipher;
mod knight_tour;
mod cbc;
mod padding;

/// Opaque cipher context
pub struct FarasContext {
    round_keys: Vec<u64>,
    permutation_path: [usize; 64],
    inverse_path: [usize; 64],
    rounds: u8,
}

/// FFI: Create new cipher context
/// 
/// # Arguments
/// * `key` - Pointer to key bytes
/// * `key_len` - Length of key
/// 
/// # Returns
/// Pointer to context or null on error
#[no_mangle]
pub unsafe extern "C" fn faras_context_new(
    key: *const c_uchar,
    key_len: c_int,
) -> *mut FarasContext {
    if key.is_null() || key_len <= 0 {
        return ptr::null_mut();
    }
    
    let key_slice = std::slice::from_raw_parts(key, key_len as usize);
    
    match create_context(key_slice) {
        Ok(ctx) => Box::into_raw(Box::new(ctx)),
        Err(_) => ptr::null_mut(),
    }
}

/// FFI: Free cipher context
#[no_mangle]
pub unsafe extern "C" fn faras_context_free(ctx: *mut FarasContext) {
    if !ctx.is_null() {
        drop(Box::from_raw(ctx));
    }
}

/// FFI: Encrypt single block (8 bytes)
/// 
/// # Arguments
/// * `ctx` - Cipher context
/// * `plaintext` - 8-byte input buffer
/// * `ciphertext` - 8-byte output buffer
#[no_mangle]
pub unsafe extern "C" fn faras_encrypt_block(
    ctx: *const FarasContext,
    plaintext: *const c_uchar,
    ciphertext: *mut c_uchar,
) -> c_int {
    if ctx.is_null() || plaintext.is_null() || ciphertext.is_null() {
        return -1;
    }
    
    let ctx = &*ctx;
    let pt = std::slice::from_raw_parts(plaintext, 8);
    let ct = std::slice::from_raw_parts_mut(ciphertext, 8);
    
    let result = encrypt_block_internal(ctx, pt);
    ct.copy_from_slice(&result);
    
    0
}

/// FFI: Decrypt single block (8 bytes)
#[no_mangle]
pub unsafe extern "C" fn faras_decrypt_block(
    ctx: *const FarasContext,
    ciphertext: *const c_uchar,
    plaintext: *mut c_uchar,
) -> c_int {
    if ctx.is_null() || ciphertext.is_null() || plaintext.is_null() {
        return -1;
    }
    
    let ctx = &*ctx;
    let ct = std::slice::from_raw_parts(ciphertext, 8);
    let pt = std::slice::from_raw_parts_mut(plaintext, 8);
    
    let result = decrypt_block_internal(ctx, ct);
    pt.copy_from_slice(&result);
    
    0
}

/// FFI: CBC Encrypt
/// 
/// # Arguments
/// * `ctx` - Cipher context
/// * `plaintext` - Input buffer
/// * `plaintext_len` - Input length
/// * `iv` - 8-byte IV
/// * `ciphertext` - Output buffer (must be pre-allocated)
/// * `ciphertext_len` - Output length pointer
#[no_mangle]
pub unsafe extern "C" fn faras_cbc_encrypt(
    ctx: *const FarasContext,
    plaintext: *const c_uchar,
    plaintext_len: c_int,
    iv: *const c_uchar,
    ciphertext: *mut c_uchar,
    ciphertext_len: *mut c_int,
) -> c_int {
    if ctx.is_null() || plaintext.is_null() || iv.is_null() {
        return -1;
    }
    
    let ctx = &*ctx;
    let pt = std::slice::from_raw_parts(plaintext, plaintext_len as usize);
    let iv_arr: [u8; 8] = {
        let iv_slice = std::slice::from_raw_parts(iv, 8);
        iv_slice.try_into().unwrap()
    };
    
    match cbc_encrypt_internal(ctx, pt, &iv_arr) {
        Ok(result) => {
            let out_len = result.len();
            if ciphertext_len.is_null() {
                return -1;
            }
            *ciphertext_len = out_len as c_int;
            
            if ciphertext.is_null() {
                return 0; // Return needed size
            }
            
            let ct = std::slice::from_raw_parts_mut(ciphertext, out_len);
            ct.copy_from_slice(&result);
            0
        }
        Err(_) => -1,
    }
}

/// FFI: CBC Decrypt
#[no_mangle]
pub unsafe extern "C" fn faras_cbc_decrypt(
    ctx: *const FarasContext,
    ciphertext: *const c_uchar,
    ciphertext_len: c_int,
    iv: *const c_uchar,
    plaintext: *mut c_uchar,
    plaintext_len: *mut c_int,
) -> c_int {
    if ctx.is_null() || ciphertext.is_null() || iv.is_null() {
        return -1;
    }
    
    let ctx = &*ctx;
    let ct = std::slice::from_raw_parts(ciphertext, ciphertext_len as usize);
    let iv_arr: [u8; 8] = {
        let iv_slice = std::slice::from_raw_parts(iv, 8);
        iv_slice.try_into().unwrap()
    };
    
    match cbc_decrypt_internal(ctx, ct, &iv_arr) {
        Ok(result) => {
            let out_len = result.len();
            if plaintext_len.is_null() {
                return -1;
            }
            *plaintext_len = out_len as c_int;
            
            if plaintext.is_null() {
                return 0;
            }
            
            let pt = std::slice::from_raw_parts_mut(plaintext, out_len);
            pt.copy_from_slice(&result);
            0
        }
        Err(_) => -1,
    }
}

/// FFI: Get version string
#[no_mangle]
pub extern "C" fn faras_version() -> *const u8 {
    b"Faras Cipher Standard v1.0.0\0".as_ptr()
}

/// FFI: Get block size (always 8)
#[no_mangle]
pub extern "C" fn faras_block_size() -> c_int {
    8
}

// ============================================================================
// Internal Implementation
// ============================================================================

use sha2::{Digest, Sha256};

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const SBOX_INV: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const DEFAULT_ROUNDS: u8 = 16;
const BLOCK_SIZE: usize = 8;

fn create_context(key: &[u8]) -> Result<FarasContext, ()> {
    // Normalize key using SHA-256
    let mut hasher = Sha256::new();
    hasher.update(key);
    let normalized_key = hasher.finalize();
    
    // Derive round keys
    let mut round_keys = Vec::with_capacity(DEFAULT_ROUNDS as usize);
    for i in 0..DEFAULT_ROUNDS {
        let mut hasher = Sha256::new();
        hasher.update(&normalized_key);
        hasher.update(&[i]);
        let hash = hasher.finalize();
        
        let round_key = u64::from_le_bytes([
            hash[0], hash[1], hash[2], hash[3],
            hash[4], hash[5], hash[6], hash[7],
        ]);
        round_keys.push(round_key);
    }
    
    // Generate Knight's Tour path
    let seed = u64::from_le_bytes(normalized_key[..8].try_into().unwrap());
    let permutation_path = generate_knight_tour(seed);
    let inverse_path = compute_inverse_path(&permutation_path);
    
    Ok(FarasContext {
        round_keys,
        permutation_path,
        inverse_path,
        rounds: DEFAULT_ROUNDS,
    })
}

fn generate_knight_tour(seed: u64) -> [usize; 64] {
    const KNIGHT_MOVES: [(i8, i8); 8] = [
        (-2, -1), (-2, 1), (-1, -2), (-1, 2),
        (1, -2), (1, 2), (2, -1), (2, 1)
    ];
    
    let mut visited = [false; 64];
    let mut path = [0usize; 64];
    
    let start = (seed % 64) as usize;
    path[0] = start;
    visited[start] = true;
    
    let mut current = start;
    
    for i in 1..64 {
        let row = current / 8;
        let col = current % 8;
        
        let mut moves: Vec<usize> = Vec::new();
        for &(dr, dc) in &KNIGHT_MOVES {
            let new_row = row as i8 + dr;
            let new_col = col as i8 + dc;
            
            if new_row >= 0 && new_row < 8 && new_col >= 0 && new_col < 8 {
                let new_pos = (new_row as usize) * 8 + (new_col as usize);
                if !visited[new_pos] {
                    moves.push(new_pos);
                }
            }
        }
        
        if moves.is_empty() {
            for j in 0..64 {
                if !visited[j] {
                    path[i] = j;
                    visited[j] = true;
                    current = j;
                    break;
                }
            }
        } else {
            // Warnsdorff's Rule: select move with minimum degree
            let mut best = moves[0];
            let mut min_degree = 255u8;
            
            for &m in &moves {
                visited[m] = true;
                let degree = count_available_moves(m, &visited);
                visited[m] = false;
                
                if degree < min_degree {
                    min_degree = degree;
                    best = m;
                }
            }
            
            path[i] = best;
            visited[best] = true;
            current = best;
        }
    }
    
    path
}

fn count_available_moves(pos: usize, visited: &[bool; 64]) -> u8 {
    const KNIGHT_MOVES: [(i8, i8); 8] = [
        (-2, -1), (-2, 1), (-1, -2), (-1, 2),
        (1, -2), (1, 2), (2, -1), (2, 1)
    ];
    
    let row = pos / 8;
    let col = pos % 8;
    let mut count = 0u8;
    
    for &(dr, dc) in &KNIGHT_MOVES {
        let new_row = row as i8 + dr;
        let new_col = col as i8 + dc;
        
        if new_row >= 0 && new_row < 8 && new_col >= 0 && new_col < 8 {
            let new_pos = (new_row as usize) * 8 + (new_col as usize);
            if !visited[new_pos] {
                count += 1;
            }
        }
    }
    
    count
}

fn compute_inverse_path(path: &[usize; 64]) -> [usize; 64] {
    let mut inverse = [0usize; 64];
    for (src, &dest) in path.iter().enumerate() {
        inverse[dest] = src;
    }
    inverse
}

fn encrypt_block_internal(ctx: &FarasContext, plaintext: &[u8]) -> [u8; 8] {
    let mut state = u64::from_le_bytes(plaintext.try_into().unwrap());
    
    for round in 0..ctx.rounds as usize {
        state ^= ctx.round_keys[round];
        state = apply_sbox(state);
        state = apply_permutation(state, &ctx.permutation_path);
    }
    
    state.to_le_bytes()
}

fn decrypt_block_internal(ctx: &FarasContext, ciphertext: &[u8]) -> [u8; 8] {
    let mut state = u64::from_le_bytes(ciphertext.try_into().unwrap());
    
    for round in (0..ctx.rounds as usize).rev() {
        state = apply_inverse_permutation(state, &ctx.inverse_path);
        state = apply_inverse_sbox(state);
        state ^= ctx.round_keys[round];
    }
    
    state.to_le_bytes()
}

fn apply_sbox(state: u64) -> u64 {
    let bytes = state.to_le_bytes();
    let mut result = 0u64;
    for (i, &byte) in bytes.iter().enumerate() {
        result |= (SBOX[byte as usize] as u64) << (i * 8);
    }
    result
}

fn apply_inverse_sbox(state: u64) -> u64 {
    let bytes = state.to_le_bytes();
    let mut result = 0u64;
    for (i, &byte) in bytes.iter().enumerate() {
        result |= (SBOX_INV[byte as usize] as u64) << (i * 8);
    }
    result
}

fn apply_permutation(state: u64, path: &[usize; 64]) -> u64 {
    let mut new_state = 0u64;
    for (src, &dest) in path.iter().enumerate() {
        let bit = (state >> src) & 1;
        new_state |= bit << dest;
    }
    new_state
}

fn apply_inverse_permutation(state: u64, inverse_path: &[usize; 64]) -> u64 {
    let mut new_state = 0u64;
    for (dest, &src) in inverse_path.iter().enumerate() {
        let bit = (state >> src) & 1;
        new_state |= bit << dest;
    }
    new_state
}

// PKCS#7 Padding
fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let padding_len = BLOCK_SIZE - (data.len() % BLOCK_SIZE);
    let mut result = Vec::with_capacity(data.len() + padding_len);
    result.extend_from_slice(data);
    result.extend(std::iter::repeat(padding_len as u8).take(padding_len));
    result
}

fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, ()> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    
    let padding_len = data[data.len() - 1] as usize;
    if padding_len == 0 || padding_len > BLOCK_SIZE {
        return Err(());
    }
    
    for i in 0..padding_len {
        if data[data.len() - 1 - i] as usize != padding_len {
            return Err(());
        }
    }
    
    Ok(data[..data.len() - padding_len].to_vec())
}

// CBC Mode
fn cbc_encrypt_internal(ctx: &FarasContext, plaintext: &[u8], iv: &[u8; 8]) -> Result<Vec<u8>, ()> {
    let padded = pkcs7_pad(plaintext);
    let mut ciphertext = Vec::with_capacity(padded.len());
    let mut prev_block = *iv;
    
    for chunk in padded.chunks(BLOCK_SIZE) {
        let mut xored = [0u8; 8];
        for i in 0..8 {
            xored[i] = chunk[i] ^ prev_block[i];
        }
        
        let encrypted = encrypt_block_internal(ctx, &xored);
        ciphertext.extend_from_slice(&encrypted);
        prev_block = encrypted;
    }
    
    Ok(ciphertext)
}

fn cbc_decrypt_internal(ctx: &FarasContext, ciphertext: &[u8], iv: &[u8; 8]) -> Result<Vec<u8>, ()> {
    if ciphertext.len() % BLOCK_SIZE != 0 {
        return Err(());
    }
    
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let mut prev_block = *iv;
    
    for chunk in ciphertext.chunks(BLOCK_SIZE) {
        let block: [u8; 8] = chunk.try_into().unwrap();
        let decrypted = decrypt_block_internal(ctx, &block);
        
        let mut xored = [0u8; 8];
        for i in 0..8 {
            xored[i] = decrypted[i] ^ prev_block[i];
        }
        plaintext.extend_from_slice(&xored);
        prev_block = block;
    }
    
    pkcs7_unpad(&plaintext)
}
