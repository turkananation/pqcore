// PQFirmware boot image header constants behind a C ABI.
//
// build.rs compiles this translation unit against pqfirmware's public
// headers and archives it into the conformance test binary. src/lib.rs then
// compares every value with pqfoundry-image (Rust), so a field, offset, magic
// or algorithm-id change on either side fails the build or the test.
//
// Every export returns `unsigned long long` so one ABI covers offsets, sizes,
// magic words and enum values without width ambiguity.

#include "pqfw/boot/image_header.hpp"

#include <cstddef>

using u64 = unsigned long long;

extern "C" {

u64 pqfw_c_image_magic() { return pqfw::boot::kImageMagic; }
u64 pqfw_c_image_header_version() { return pqfw::boot::kImageHeaderVersion; }

u64 pqfw_c_header_magic_offset() { return pqfw::boot::kHeaderMagicOffset; }
u64 pqfw_c_header_version_offset() { return pqfw::boot::kHeaderVersionOffset; }
u64 pqfw_c_header_svn_offset() { return pqfw::boot::kHeaderSvnOffset; }
u64 pqfw_c_header_sku_offset() { return pqfw::boot::kHeaderSkuOffset; }
u64 pqfw_c_header_image_size_offset() {
  return pqfw::boot::kHeaderImageSizeOffset;
}
u64 pqfw_c_header_sig_algo_offset() {
  return pqfw::boot::kHeaderSigAlgoOffset;
}
u64 pqfw_c_header_hash_offset() { return pqfw::boot::kHeaderHashOffset; }
u64 pqfw_c_header_crc_offset() { return pqfw::boot::kHeaderCrcOffset; }
u64 pqfw_c_header_signature_offset() {
  return pqfw::boot::kHeaderSignatureOffset;
}

u64 pqfw_c_signature_descriptor_magic() {
  return pqfw::boot::kSignatureDescriptorMagic;
}
u64 pqfw_c_signature_descriptor_bytes() {
  return pqfw::boot::kSignatureDescriptorBytes;
}
u64 pqfw_c_descriptor_magic_offset() {
  return offsetof(pqfw::boot::SignatureDescriptor, magic);
}
u64 pqfw_c_descriptor_algorithm_offset() {
  return offsetof(pqfw::boot::SignatureDescriptor, algorithm);
}
u64 pqfw_c_descriptor_signature_offset_offset() {
  return offsetof(pqfw::boot::SignatureDescriptor, signature_offset);
}
u64 pqfw_c_descriptor_signature_length_offset() {
  return offsetof(pqfw::boot::SignatureDescriptor, signature_length);
}
u64 pqfw_c_descriptor_reserved_offset() {
  return offsetof(pqfw::boot::SignatureDescriptor, reserved);
}

u64 pqfw_c_signature_algorithm_ml_dsa_65() {
  return static_cast<u64>(pqfw::boot::SignatureAlgorithm::kMlDsa65);
}
u64 pqfw_c_signature_algorithm_ml_dsa_87() {
  return static_cast<u64>(pqfw::boot::SignatureAlgorithm::kMlDsa87);
}
u64 pqfw_c_signature_algorithm_lms() {
  return static_cast<u64>(pqfw::boot::SignatureAlgorithm::kLms);
}
u64 pqfw_c_signature_algorithm_hss() {
  return static_cast<u64>(pqfw::boot::SignatureAlgorithm::kHss);
}

u64 pqfw_c_sizeof_image_header() {
  return sizeof(pqfw::boot::ImageHeader);
}
u64 pqfw_c_sizeof_signature_descriptor() {
  return sizeof(pqfw::boot::SignatureDescriptor);
}
u64 pqfw_c_hash_bytes() { return pqfw::kHashBytes; }
u64 pqfw_c_image_header_bytes() { return pqfw::kImageHeaderBytes; }
u64 pqfw_c_image_signature_bytes() { return pqfw::kImageSignatureBytes; }

}  // extern "C"
