//! HorizonPass crypto engine.
//!
//! Implements Argon2id KDF and AES-256-GCM AEAD via the Zig stdlib
//! (`std.crypto.pwhash.argon2` and `std.crypto.aead.aes_gcm.Aes256Gcm`). No
//! third-party crypto. All exported symbols use the C ABI and live behind
//! the contract documented in `include/horizonpass_engine.h`.
//!
//! Zero-on-drop discipline: every transient stack buffer that ever held key
//! material is wiped with `secureZero` before the function returns. Output
//! buffers are owned by the caller; the engine fills them and leaves the
//! responsibility for wiping with the consumer.

const std = @import("std");
const builtin = @import("builtin");
const argon2 = std.crypto.pwhash.argon2;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;

const HP_OK: c_int = 0;
const HP_ERR_INVALID_ARG: c_int = -1;
const HP_ERR_AUTH_FAIL: c_int = -2;
const HP_ERR_INTERNAL: c_int = -3;
const HP_ERR_BUFFER_TOO_SMALL: c_int = -4;

const VERSION: [*:0]const u8 = "horizonpass-engine 0.1.0";

/// Volatile, optimizer-resistant zero. `@memset` over a `volatile` pointer
/// view defeats dead-store elimination on every backend Zig 0.15.2 ships.
fn secureZero(buf: []u8) void {
    const vp: [*]volatile u8 = @ptrCast(buf.ptr);
    var i: usize = 0;
    while (i < buf.len) : (i += 1) vp[i] = 0;
}

// ----- Argon2id ------------------------------------------------------------

/// Derive a key from a password with Argon2id.
///
/// See `hp_argon2id` in the header for the contract. Errors are mapped:
/// any allocator failure or argon2 internal error becomes `HP_ERR_INTERNAL`.
export fn hp_argon2id(
    password: [*]const u8,
    password_len: usize,
    salt: [*]const u8,
    salt_len: usize,
    t_cost: u32,
    m_cost_kib: u32,
    parallelism: u32,
    out_key: [*]u8,
    out_key_len: usize,
) c_int {
    if (password_len == 0 or salt_len == 0 or out_key_len == 0) {
        return HP_ERR_INVALID_ARG;
    }
    if (parallelism == 0 or parallelism > 0xFFFFFF) {
        return HP_ERR_INVALID_ARG;
    }
    if (t_cost == 0 or m_cost_kib < 8) {
        return HP_ERR_INVALID_ARG;
    }

    const params = argon2.Params{
        .t = t_cost,
        .m = m_cost_kib,
        .p = @intCast(parallelism),
    };
    argon2.kdf(
        std.heap.c_allocator,
        out_key[0..out_key_len],
        password[0..password_len],
        salt[0..salt_len],
        params,
        .argon2id,
    ) catch {
        // Zero whatever may have been partially written.
        secureZero(out_key[0..out_key_len]);
        return HP_ERR_INTERNAL;
    };
    return HP_OK;
}

// ----- AES-256-GCM ---------------------------------------------------------

export fn hp_aes256gcm_encrypt(
    key: [*]const u8,
    key_len: usize,
    plaintext: [*]const u8,
    plaintext_len: usize,
    aad: [*]const u8,
    aad_len: usize,
    out_nonce: [*]u8,
    out_ct: [*]u8,
    out_tag: [*]u8,
) c_int {
    if (key_len != 32) return HP_ERR_INVALID_ARG;

    var key_buf: [32]u8 = undefined;
    @memcpy(key_buf[0..], key[0..32]);
    defer secureZero(&key_buf);

    var nonce: [12]u8 = undefined;
    std.crypto.random.bytes(&nonce);
    @memcpy(out_nonce[0..12], &nonce);

    var tag: [16]u8 = undefined;
    const aad_slice = if (aad_len == 0) &[_]u8{} else aad[0..aad_len];

    Aes256Gcm.encrypt(
        out_ct[0..plaintext_len],
        &tag,
        plaintext[0..plaintext_len],
        aad_slice,
        nonce,
        key_buf,
    );
    @memcpy(out_tag[0..16], &tag);
    return HP_OK;
}

export fn hp_aes256gcm_decrypt(
    key: [*]const u8,
    key_len: usize,
    nonce: [*]const u8,
    nonce_len: usize,
    ciphertext: [*]const u8,
    ciphertext_len: usize,
    aad: [*]const u8,
    aad_len: usize,
    tag: [*]const u8,
    tag_len: usize,
    out_pt: [*]u8,
) c_int {
    if (key_len != 32) return HP_ERR_INVALID_ARG;
    if (nonce_len != 12) return HP_ERR_INVALID_ARG;
    if (tag_len != 16) return HP_ERR_INVALID_ARG;

    var key_buf: [32]u8 = undefined;
    @memcpy(key_buf[0..], key[0..32]);
    defer secureZero(&key_buf);

    var nonce_buf: [12]u8 = undefined;
    @memcpy(nonce_buf[0..], nonce[0..12]);

    var tag_buf: [16]u8 = undefined;
    @memcpy(tag_buf[0..], tag[0..16]);

    const aad_slice = if (aad_len == 0) &[_]u8{} else aad[0..aad_len];

    Aes256Gcm.decrypt(
        out_pt[0..ciphertext_len],
        ciphertext[0..ciphertext_len],
        tag_buf,
        aad_slice,
        nonce_buf,
        key_buf,
    ) catch {
        secureZero(out_pt[0..ciphertext_len]);
        return HP_ERR_AUTH_FAIL;
    };
    return HP_OK;
}

// ----- Utilities -----------------------------------------------------------

export fn hp_random_bytes(buf: [*]u8, buf_len: usize) c_int {
    if (buf_len == 0) return HP_ERR_INVALID_ARG;
    std.crypto.random.bytes(buf[0..buf_len]);
    return HP_OK;
}

export fn hp_secure_zero(buf: ?*anyopaque, buf_len: usize) void {
    if (buf == null or buf_len == 0) return;
    const p: [*]u8 = @ptrCast(buf.?);
    secureZero(p[0..buf_len]);
}

export fn hp_engine_version() [*:0]const u8 {
    return VERSION;
}

// ----- Tests ---------------------------------------------------------------

test "argon2id derives stable key for fixed inputs" {
    var key: [32]u8 = undefined;
    const pw = "correct horse battery staple";
    const salt: [16]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const rc = hp_argon2id(pw.ptr, pw.len, &salt, salt.len, 2, 1 << 14, 2, &key, key.len);
    try std.testing.expectEqual(@as(c_int, 0), rc);
    // Second call with identical inputs must yield identical output.
    var key2: [32]u8 = undefined;
    _ = hp_argon2id(pw.ptr, pw.len, &salt, salt.len, 2, 1 << 14, 2, &key2, key2.len);
    try std.testing.expectEqualSlices(u8, &key, &key2);
}

test "aes-256-gcm round-trip" {
    var key: [32]u8 = undefined;
    std.crypto.random.bytes(&key);
    const pt = "vault contents here";
    var ct: [pt.len]u8 = undefined;
    var nonce: [12]u8 = undefined;
    var tag: [16]u8 = undefined;
    const aad = "horizonpass-v1";
    var rc = hp_aes256gcm_encrypt(&key, 32, pt.ptr, pt.len, aad.ptr, aad.len, &nonce, &ct, &tag);
    try std.testing.expectEqual(@as(c_int, 0), rc);
    var out: [pt.len]u8 = undefined;
    rc = hp_aes256gcm_decrypt(&key, 32, &nonce, 12, &ct, ct.len, aad.ptr, aad.len, &tag, 16, &out);
    try std.testing.expectEqual(@as(c_int, 0), rc);
    try std.testing.expectEqualSlices(u8, pt, &out);
}

test "aes-256-gcm tamper detection" {
    var key: [32]u8 = undefined;
    std.crypto.random.bytes(&key);
    const pt = "secret";
    var ct: [pt.len]u8 = undefined;
    var nonce: [12]u8 = undefined;
    var tag: [16]u8 = undefined;
    _ = hp_aes256gcm_encrypt(&key, 32, pt.ptr, pt.len, &[_]u8{}, 0, &nonce, &ct, &tag);
    tag[0] ^= 0xFF;
    var out: [pt.len]u8 = undefined;
    const rc = hp_aes256gcm_decrypt(&key, 32, &nonce, 12, &ct, ct.len, &[_]u8{}, 0, &tag, 16, &out);
    try std.testing.expectEqual(@as(c_int, -2), rc);
}
