/**
 * funsigner.js — Funscript JSON steganography signer/decrypter.
 * Copyright (c) 2026 Feifanwu Technology. MIT License.
 *
 * Single-file, zero-dependency JavaScript library. Works in browsers and Node.js.
 *
 * Usage:
 *   var signed = funsigner.sign(jsonText, "my signature");
 *   var extracted = funsigner.decrypt(signed);
 */
(function (root, factory) {
    if (typeof define === 'function' && define.amd) {
        define([], factory);
    } else if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.funsigner = factory();
    }
}(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    // ── GF(2^7) arithmetic tables ───────────────────────────────────────────

    var M = 7;
    var N = 127;
    var K = 106;
    var T = 3;
    var PRIM = 0x89;

    var exp = new Array(N * 2);
    var log = new Array(N + 1);

    var x = 1;
    for (var i = 0; i < N; i++) {
        exp[i] = x;
        log[x] = i;
        x <<= 1;
        if (x & (1 << M)) {
            x ^= PRIM;
        }
        x &= N;
    }
    for (var i2 = N; i2 < N * 2; i2++) {
        exp[i2] = exp[i2 - N];
    }

    function gf_mul(a, b) {
        if (a === 0 || b === 0) return 0;
        return exp[log[a] + log[b]];
    }

    function gf_inv(a) {
        if (a === 0) return 0;
        return exp[N - log[a]];
    }

    function gf_pow(a, n) {
        if (a === 0) return 0;
        if (n === 0) return 1;
        return exp[(log[a] * n) % N];
    }

    function gf_poly_mul(p, q) {
        var res = new Array(p.length + q.length - 1);
        for (var i = 0; i < res.length; i++) { res[i] = 0; }
        for (var i = 0; i < p.length; i++) {
            if (p[i] === 0) continue;
            for (var j = 0; j < q.length; j++) {
                if (q[j] === 0) continue;
                res[i + j] ^= gf_mul(p[i], q[j]);
            }
        }
        while (res.length > 0 && res[res.length - 1] === 0) res.pop();
        return res;
    }

    function min_poly(alpha_pow) {
        var conj = [];
        var cur = alpha_pow;
        while (conj.indexOf(cur) === -1) {
            conj.push(cur);
            cur = (cur * 2) % N;
        }
        var poly = [exp[conj[0]], 1];
        for (var i = 1; i < conj.length; i++) {
            poly = gf_poly_mul(poly, [exp[conj[i]], 1]);
        }
        for (var i = 0; i < poly.length; i++) {
            poly[i] = Math.min(poly[i], 1);
        }
        return poly;
    }

    function bin_mul(p, q) {
        var res = new Array(p.length + q.length - 1);
        for (var i = 0; i < res.length; i++) { res[i] = 0; }
        for (var i = 0; i < p.length; i++) {
            if (p[i] === 0) continue;
            for (var j = 0; j < q.length; j++) {
                if (q[j] === 0) continue;
                res[i + j] ^= 1;
            }
        }
        return res;
    }

    var m1 = min_poly(1);
    var m3 = min_poly(3);
    var m5 = min_poly(5);
    var GENERATOR = bin_mul(bin_mul(m1, m3), m5);

    // ── BCH(127,106,3) ──────────────────────────────────────────────────────

    function bch_encode(data) {
        var gen_deg = GENERATOR.length - 1;
        var dividend = new Array(N);
        for (var i = 0; i < N; i++) { dividend[i] = 0; }
        for (var i = 0; i < K; i++) {
            if (data[i]) {
                dividend[N - 1 - i] = 1;
            }
        }
        for (var i = N - 1; i >= gen_deg; i--) {
            if (dividend[i]) {
                for (var j = 0; j <= gen_deg; j++) {
                    dividend[i - gen_deg + j] ^= GENERATOR[j];
                }
            }
        }
        var parity = new Array(gen_deg);
        for (var j = 0; j < gen_deg; j++) {
            parity[j] = dividend[gen_deg - 1 - j];
        }
        return data.concat(parity);
    }

    function bch_syndrome(cw) {
        var s = new Array(6);
        for (var i = 0; i < 6; i++) {
            var ap = i + 1;
            var val = 0;
            for (var j = 0; j < cw.length; j++) {
                if (cw[j]) {
                    val ^= exp[(ap * (N - 1 - j)) % N];
                }
            }
            s[i] = val;
        }
        return s;
    }

    function berlekamp_massey(s) {
        var sigma = [1];
        var b = [1];
        var L = 0;
        var m = 1;
        for (var r = 0; r < 2 * T; r++) {
            var d = s[r];
            for (var i = 1; i <= L; i++) {
                if (i < sigma.length) {
                    d ^= gf_mul(sigma[i], s[r - i]);
                }
            }
            if (d === 0) {
                m++;
            } else {
                var b_shifted = [];
                for (var z = 0; z < m; z++) { b_shifted.push(0); }
                b_shifted = b_shifted.concat(b);
                var max_len = Math.max(sigma.length, b_shifted.length);
                var sigma_p = sigma.slice();
                while (sigma_p.length < max_len) { sigma_p.push(0); }
                var b_p = b_shifted.slice();
                while (b_p.length < max_len) { b_p.push(0); }
                var t = new Array(max_len);
                for (var i = 0; i < max_len; i++) {
                    t[i] = sigma_p[i] ^ gf_mul(d, b_p[i]);
                }
                if (2 * L <= r) {
                    var inv_d = gf_inv(d);
                    b = [];
                    for (var i = 0; i < sigma.length; i++) {
                        b.push(gf_mul(sigma[i], inv_d));
                    }
                    L = r + 1 - L;
                    m = 1;
                } else {
                    m++;
                }
                sigma = t;
            }
        }
        while (sigma.length > 0 && sigma[sigma.length - 1] === 0) sigma.pop();
        return sigma;
    }

    function chien_search(sigma) {
        var errors = [];
        for (var i = 0; i < N; i++) {
            var val = 0;
            for (var j = 0; j < sigma.length; j++) {
                if (sigma[j]) {
                    val ^= gf_mul(sigma[j], gf_pow(exp[i], j));
                }
            }
            if (val === 0) {
                errors.push(((i - 1) % N + N) % N);
            }
        }
        return errors;
    }

    function bch_decode(cw) {
        var s = bch_syndrome(cw);
        var all_zero = true;
        for (var i = 0; i < s.length; i++) {
            if (s[i] !== 0) { all_zero = false; break; }
        }
        if (all_zero) {
            return { data: cw.slice(0, K), corrected: 0 };
        }
        var sigma = berlekamp_massey(s);
        if (sigma.length - 1 > T) {
            return { data: cw.slice(0, K), corrected: -1 };
        }
        var errors = chien_search(sigma);
        if (errors.length !== sigma.length - 1) {
            return { data: cw.slice(0, K), corrected: -1 };
        }
        var fixed = cw.slice();
        for (var i = 0; i < errors.length; i++) {
            fixed[errors[i]] ^= 1;
        }
        return { data: fixed.slice(0, K), corrected: errors.length };
    }

    // ── Block interleaver (DEPTH=16) ────────────────────────────────────────

    var DEPTH = 16;

    function interleave(bits) {
        var n = bits.length;
        var cols = DEPTH;
        var rows = Math.ceil(n / cols);
        var result = [];
        for (var c = 0; c < cols; c++) {
            for (var r = 0; r < rows; r++) {
                var idx = r * cols + c;
                if (idx < n) {
                    result.push(bits[idx]);
                }
            }
        }
        return result;
    }

    function deinterleave(bits) {
        var n = bits.length;
        var cols = DEPTH;
        var rows = Math.ceil(n / cols);
        var result = new Array(n);
        var idx = 0;
        for (var c = 0; c < cols; c++) {
            for (var r = 0; r < rows; r++) {
                var pos = r * cols + c;
                if (pos < n) {
                    result[pos] = bits[idx];
                    idx++;
                }
            }
        }
        return result;
    }

    // ── Encoder ─────────────────────────────────────────────────────────────

    var MAGIC = 0xA5A5;

    function to_ascii_bytes(str) {
        var bytes = [];
        for (var i = 0; i < str.length; i++) {
            var code = str.charCodeAt(i);
            bytes.push(code < 128 ? code : 63);
        }
        return bytes;
    }

    function from_ascii_bytes(bytes) {
        var str = '';
        for (var i = 0; i < bytes.length; i++) {
            str += String.fromCharCode(bytes[i]);
        }
        return str;
    }

    function build_chunk_bits(text_bytes) {
        var length = text_bytes.length;
        var checksum = 0;
        for (var i = 0; i < length; i++) {
            checksum ^= text_bytes[i];
        }

        var payload = [];
        for (var i = 15; i >= 0; i--) {
            payload.push((MAGIC >> i) & 1);
        }
        for (var i = 15; i >= 0; i--) {
            payload.push((length >> i) & 1);
        }
        for (var b = 0; b < length; b++) {
            for (var i = 7; i >= 0; i--) {
                payload.push((text_bytes[b] >> i) & 1);
            }
        }
        for (var i = 7; i >= 0; i--) {
            payload.push((checksum >> i) & 1);
        }

        var pad_len = (K - (payload.length % K)) % K;
        for (var i = 0; i < pad_len; i++) { payload.push(0); }

        var result = [];
        for (var i = 0; i < payload.length; i += K) {
            var block = payload.slice(i, i + K);
            result = result.concat(bch_encode(block));
        }
        return result;
    }

    function adjust_to_parity(value, target_bit, min_val, max_val) {
        if (value >= min_val &&
            (max_val === null || max_val === undefined || value <= max_val) &&
            (value & 1) === target_bit) {
            return value;
        }

        var limit = 10000;
        for (var offset = 1; offset < limit; offset++) {
            for (var s = 0; s < 2; s++) {
                var sign = s === 0 ? -1 : 1;
                var candidate = value + sign * offset;
                if (candidate < min_val) continue;
                if (max_val !== null && max_val !== undefined && candidate > max_val) continue;
                if ((candidate & 1) === target_bit) {
                    return candidate;
                }
            }
        }

        throw new Error(
            'Cannot adjust value=' + value + ' to parity=' + target_bit +
            ' within min=' + min_val + ', max=' + max_val
        );
    }

    function encode_to_arrays(text, ats, poses) {
        var text_bytes = to_ascii_bytes(text);
        var chunk_bits = build_chunk_bits(text_bytes);
        var chunk_size = chunk_bits.length;

        var n_elements = Math.min(ats.length, poses.length);
        var max_chunks = Math.floor(n_elements / chunk_size);
        if (max_chunks === 0) {
            throw new Error(
                'arrays too short: need at least ' + chunk_size +
                ' elements per array, got ats=' + ats.length + ', poses=' + poses.length
            );
        }

        var used_bits = max_chunks * chunk_size;
        var pad = n_elements - used_bits;

        var bitstream = [];
        for (var c = 0; c < max_chunks; c++) {
            bitstream = bitstream.concat(interleave(chunk_bits));
        }
        for (var i = 0; i < pad; i++) { bitstream.push(0); }

        var encoded_ats = ats.slice();
        var encoded_poses = poses.slice();
        var prev_at = 0;

        for (var i = 0; i < n_elements; i++) {
            var new_at = adjust_to_parity(
                encoded_ats[i], bitstream[i], prev_at, null
            );
            encoded_ats[i] = new_at;
            prev_at = new_at;

            var new_pos = adjust_to_parity(
                encoded_poses[i], bitstream[i], 0, 100
            );
            encoded_poses[i] = new_pos;
        }

        return [encoded_ats, encoded_poses];
    }

    // ── Decoder ─────────────────────────────────────────────────────────────

    function decode_bit(value) {
        return value & 1;
    }

    function extract_from_payload(payload) {
        var n = payload.length;
        var magic_high = (MAGIC >> 8) & 0xFF;
        var magic_low = MAGIC & 0xFF;

        for (var start = 0; start <= n - 16; start++) {
            var match_byte0 = 0;
            for (var j = 0; j < 8; j++) {
                match_byte0 = (match_byte0 << 1) | payload[start + j];
            }
            var match_byte1 = 0;
            for (var j = 0; j < 8; j++) {
                match_byte1 = (match_byte1 << 1) | payload[start + 8 + j];
            }

            if (match_byte0 !== magic_high || match_byte1 !== magic_low) {
                continue;
            }

            if (start + 32 > n) continue;

            var length = 0;
            for (var j = 0; j < 16; j++) {
                length = (length << 1) | payload[start + 16 + j];
            }

            var total = 32 + length * 8 + 8;
            if (start + total > n) continue;

            var data_bytes = [];
            var data_start = start + 32;
            for (var j = 0; j < length; j++) {
                var byte = 0;
                for (var k = 0; k < 8; k++) {
                    byte = (byte << 1) | payload[data_start + j * 8 + k];
                }
                data_bytes.push(byte);
            }

            var stored_checksum = 0;
            var cs_start = data_start + length * 8;
            for (var k = 0; k < 8; k++) {
                stored_checksum = (stored_checksum << 1) | payload[cs_start + k];
            }

            var calculated = 0;
            for (var b = 0; b < data_bytes.length; b++) {
                calculated ^= data_bytes[b];
            }

            if (calculated !== stored_checksum) continue;

            return from_ascii_bytes(data_bytes);
        }

        return '';
    }

    function try_decode_chunk(bits, start, chunk_size) {
        var segment = bits.slice(start, start + chunk_size);
        var deint = deinterleave(segment);

        var v = 0;
        for (var j = 0; j < 16; j++) {
            v = (v << 1) | deint[j];
        }
        if (v !== MAGIC) return null;

        var payload = [];
        for (var i = 0; i < deint.length; i += N) {
            var cw = deint.slice(i, i + N);
            if (cw.length < N) break;
            var decoded = bch_decode(cw);
            payload = payload.concat(decoded.data);
        }

        return extract_from_payload(payload);
    }

    function try_decode_array(arr) {
        var bits = [];
        for (var i = 0; i < arr.length; i++) {
            bits.push(decode_bit(arr[i]));
        }
        var n = bits.length;

        var max_cw = Math.min(20, Math.floor(n / N));

        for (var n_cw = 1; n_cw <= max_cw; n_cw++) {
            var chunk_size = n_cw * N;
            for (var pos = 0; pos <= n - chunk_size; pos += chunk_size) {
                var result = try_decode_chunk(bits, pos, chunk_size);
                if (result !== null) return result;
            }
        }

        for (var n_cw = 1; n_cw <= max_cw; n_cw++) {
            var chunk_size = n_cw * N;
            var max_start = Math.min(chunk_size - 1, n - chunk_size);
            for (var start = 1; start <= max_start; start++) {
                var result = try_decode_chunk(bits, start, chunk_size);
                if (result !== null) return result;
            }
        }

        return null;
    }

    function decode_from_arrays(ats, poses) {
        var result = try_decode_array(ats);
        if (result !== null) return result;
        return try_decode_array(poses);
    }

    // ── Public API ──────────────────────────────────────────────────────────

    /**
     * Embed signature text into a JSON string by adjusting LSBs of actions.
     *
     * @param {string} jsonText - JSON string with an `actions` array.
     * @param {string} text - Signature text to embed.
     * @returns {string} New JSON string with signed actions.
     */
    function sign(jsonText, text) {
        var data = JSON.parse(jsonText);
        var actions = data.actions;
        var ats = [];
        var poses = [];
        for (var i = 0; i < actions.length; i++) {
            ats.push(actions[i].at);
            poses.push(actions[i].pos);
        }
        var encoded = encode_to_arrays(text, ats, poses);
        var encoded_ats = encoded[0];
        var encoded_poses = encoded[1];
        for (var i = 0; i < actions.length; i++) {
            actions[i].at = encoded_ats[i];
            actions[i].pos = encoded_poses[i];
        }
        return JSON.stringify(data, null, 2);
    }

    /**
     * Extract hidden signature text from a JSON string.
     *
     * @param {string} jsonText - JSON string with signed `actions`.
     * @returns {string|null} Extracted text, or null if no signature found.
     */
    function decrypt(jsonText) {
        var data = JSON.parse(jsonText);
        var actions = data.actions;
        var ats = [];
        var poses = [];
        for (var i = 0; i < actions.length; i++) {
            ats.push(actions[i].at);
            poses.push(actions[i].pos);
        }
        var result = decode_from_arrays(ats, poses);
        return result;
    }

    // ── Exports ─────────────────────────────────────────────────────────────

    return {
        sign: sign,
        decrypt: decrypt
    };
}));
