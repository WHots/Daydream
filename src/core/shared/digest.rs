use core::ptr;
use std::io;

use windows_sys::Win32::Security::Cryptography::{BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALGORITHM};

use crate::core::internal::error_handles::NtStatusError;

/// Calculates Shannon entropy in bits per byte from the retained input bytes.
/// `data`: the complete byte slice whose distribution is measured.
///
/// Returns zero for an empty slice or a single repeated byte.
pub fn get_data_entropy(data: &[u8]) -> f64
{
    let mut frequencies = [0usize; 256];
    for &byte in data
    {
        frequencies[usize::from(byte)] += 1;
    }

    let total = data.len() as f64;
    let mut entropy = 0.0;
    for count in frequencies.into_iter().filter(|&count| count != 0)
    {
        let probability = count as f64 / total;
        entropy -= probability * probability.log2();
    }

    entropy
}


/// Computes the SHA-256 digest of an already retained byte buffer.
/// `data`: the exact bytes whose identity should be preserved without reopening a path.
///
/// Returns the lowercase hexadecimal digest, or an `io::Error` when CNG hashing fails.
pub fn get_data_sha256(data: &[u8]) -> io::Result<String>
{
    let mut algorithm: BCRYPT_ALG_HANDLE = ptr::null_mut();
    // SAFETY NOTE - Every pointer is valid for the call, and the returned provider is closed below.
    let status = unsafe { BCryptOpenAlgorithmProvider(&mut algorithm, BCRYPT_SHA256_ALGORITHM, ptr::null(), 0) };
    NtStatusError::check(status, "BCryptOpenAlgorithmProvider")?;

    let result = hash_data(data, algorithm);

    // SAFETY NOTE - `algorithm` was successfully opened above and is closed exactly once here.
    let close_status = unsafe { BCryptCloseAlgorithmProvider(algorithm, 0) };

    let digest = result?;
    NtStatusError::check(close_status, "BCryptCloseAlgorithmProvider")?;

    Ok(digest)
}


/// Feeds bounded slices directly to a CNG hash object.
/// `data`: the retained bytes to feed into the hash.
/// `algorithm`: an open BCrypt SHA-256 algorithm provider handle.
///
/// Returns `Ok(String)` with the lowercase hexadecimal digest on success, or an `io::Error`
/// if any CNG hashing step fails. The hash object is always destroyed before return.
#[inline(always)]
fn hash_data(data: &[u8], algorithm: BCRYPT_ALG_HANDLE) -> io::Result<String>
{
    let mut hash: BCRYPT_HASH_HANDLE = ptr::null_mut();
    // SAFETY NOTE - `algorithm` is a live SHA-256 provider and the output handle pointer is valid.
    let status = unsafe { BCryptCreateHash(algorithm, &mut hash, ptr::null_mut(), 0, ptr::null(), 0, 0) };
    NtStatusError::check(status, "BCryptCreateHash")?;

    for chunk in data.chunks(64 * 1024)
    {
        // SAFETY NOTE - the hash is live and the entire chunk remains valid for the call.
        let status = unsafe { BCryptHashData(hash, chunk.as_ptr(), chunk.len() as u32, 0) };
        if let Err(error) = NtStatusError::check(status, "BCryptHashData")
        {
            // SAFETY NOTE - `hash` was successfully created above and is destroyed exactly once on this path.
            unsafe { BCryptDestroyHash(hash) };
            return Err(error.into());
        }
    }

    let mut digest = [0u8; 32];
    // SAFETY NOTE - `hash` is live and the complete digest output buffer is writable.
    let status = unsafe { BCryptFinishHash(hash, digest.as_mut_ptr(), digest.len() as u32, 0) };

    // SAFETY NOTE - `hash` was successfully created above and is destroyed exactly once here.
    let destroy_status = unsafe { BCryptDestroyHash(hash) };

    NtStatusError::check(status, "BCryptFinishHash")?;
    NtStatusError::check(destroy_status, "BCryptDestroyHash")?;

    Ok(to_hex(&digest))
}


/// Encodes a byte slice as a lowercase hexadecimal string.
/// `bytes`: the raw bytes to encode, two hex characters per byte.
///
/// Returns the encoded `String`.
#[inline(always)]
fn to_hex(bytes: &[u8]) -> String
{
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes
    {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }

    out
}


#[cfg(test)]
mod tests
{
    use super::{get_data_entropy, get_data_sha256};

    #[test]
    fn sha256_includes_the_final_partial_chunk()
    {
        let bytes = vec![b'a'; 64 * 1024 + 1];

        assert_eq!(get_data_sha256(&bytes).unwrap(), "008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430");
    }


    #[test]
    fn entropy_uses_the_complete_byte_distribution()
    {
        assert_eq!(get_data_entropy(&[]), 0.0);
        assert_eq!(get_data_entropy(&[255, 255, 255]), 0.0);
        assert_eq!(get_data_entropy(&[0, 255, 0, 255]), 1.0);
    }
}
