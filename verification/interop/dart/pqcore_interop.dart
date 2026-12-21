// Line-protocol adapter exposing the pure-Dart `pqcrypto` package to the
// PQCore interoperability harness.
//
// This file is copied into a generated project by the Rust harness; it is not
// part of the Dart repository and never modifies it.
//
// Protocol (one request per line, hex for every byte string):
//
//   mlkem_keygen alg=ML-KEM-512 seed=<64-byte d||z>
//   mlkem_encaps alg=... pk=<hex> m=<32-byte hex>
//   mlkem_decaps alg=... sk=<hex> ct=<hex>
//   mldsa_keygen alg=ML-DSA-44 seed=<32-byte xi>
//   mldsa_sign alg=... sk=<hex> msg=<hex> ctx=<hex> rnd=<32-byte hex>
//   mldsa_verify alg=... pk=<hex> msg=<hex> ctx=<hex> sig=<hex>
//   slhdsa_keygen alg=SLH-DSA-SHA2-128f seed=<3n-byte sk.seed||sk.prf||pk.seed>
//   slhdsa_sign alg=... sk=<hex> msg=<hex> ctx=<hex> mode=det
//   slhdsa_verify alg=... pk=<hex> msg=<hex> ctx=<hex> sig=<hex>
//   ping
//
// Responses are `OK key=value ...` or `ERR <message>`.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:pqcrypto/pqcrypto.dart';

final Map<String, KyberKem> _kemSets = <String, KyberKem>{
  'ML-KEM-512': PqcKem.kyber512,
  'ML-KEM-768': PqcKem.kyber768,
  'ML-KEM-1024': PqcKem.kyber1024,
};

final Map<String, DilithiumParams> _dsaSets = <String, DilithiumParams>{
  'ML-DSA-44': DilithiumParams.mlDsa44,
  'ML-DSA-65': DilithiumParams.mlDsa65,
  'ML-DSA-87': DilithiumParams.mlDsa87,
};

final Map<String, SlhDsaParams> _slhSets = <String, SlhDsaParams>{
  for (final params in SlhDsaParams.values) params.name: params,
};

Uint8List _hex(String text) {
  if (text.length.isOdd) {
    throw ArgumentError('odd hex length ${text.length}');
  }
  final out = Uint8List(text.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(text.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return out;
}

String _toHex(List<int> bytes) {
  final buffer = StringBuffer();
  for (final byte in bytes) {
    buffer.write(byte.toRadixString(16).padLeft(2, '0'));
  }
  return buffer.toString();
}

Map<String, String> _parse(String line) {
  final parts = line.trim().split(RegExp(r'\s+'));
  final args = <String, String>{};
  for (final part in parts.skip(1)) {
    final index = part.indexOf('=');
    if (index <= 0) {
      throw FormatException('malformed argument "$part"');
    }
    args[part.substring(0, index)] = part.substring(index + 1);
  }
  return args;
}

String _require(Map<String, String> args, String key) {
  final value = args[key];
  if (value == null) {
    throw ArgumentError('missing argument $key');
  }
  return value;
}

String _dispatch(String line) {
  final command = line.trim().split(RegExp(r'\s+')).first;
  final args = _parse(line);
  switch (command) {
    case 'ping':
      final version = Platform.version.split(' ').first;
      return 'sdk=$version package=pqcrypto';
    case 'mlkem_keygen':
      final kem = _kemSets[_require(args, 'alg')]!;
      final (pk, sk) = kem.generateKeyPair(_hex(_require(args, 'seed')));
      return 'pk=${_toHex(pk)} sk=${_toHex(sk)}';
    case 'mlkem_encaps':
      final kem = _kemSets[_require(args, 'alg')]!;
      final (ct, ss) = kem.encapsulate(
        _hex(_require(args, 'pk')),
        _hex(_require(args, 'm')),
      );
      return 'ct=${_toHex(ct)} ss=${_toHex(ss)}';
    case 'mlkem_decaps':
      final kem = _kemSets[_require(args, 'alg')]!;
      final ss = kem.decapsulate(
        _hex(_require(args, 'sk')),
        _hex(_require(args, 'ct')),
      );
      return 'ss=${_toHex(ss)}';
    case 'mldsa_keygen':
      final params = _dsaSets[_require(args, 'alg')]!;
      final (pk, sk) = MlDsa.generateKeyPairSeeded(
        params,
        _hex(_require(args, 'seed')),
      );
      return 'pk=${_toHex(pk)} sk=${_toHex(sk)}';
    case 'mldsa_sign':
      final params = _dsaSets[_require(args, 'alg')]!;
      final signature = MlDsa.signDeterministic(
        _hex(_require(args, 'sk')),
        _hex(_require(args, 'msg')),
        params,
        ctx: _hex(_require(args, 'ctx')),
      );
      return 'sig=${_toHex(signature)}';
    case 'mldsa_verify':
      final params = _dsaSets[_require(args, 'alg')]!;
      final valid = MlDsa.verify(
        _hex(_require(args, 'pk')),
        _hex(_require(args, 'msg')),
        _hex(_require(args, 'sig')),
        params,
        ctx: _hex(_require(args, 'ctx')),
      );
      return 'valid=${valid ? 1 : 0}';
    case 'slhdsa_keygen':
      final params = _slhSets[_require(args, 'alg')]!;
      final seed = _hex(_require(args, 'seed'));
      final n = params.n;
      final (pk, sk) = SlhDsa.generateKeyPairSeeded(
        params,
        Uint8List.sublistView(seed, 0, n),
        Uint8List.sublistView(seed, n, 2 * n),
        Uint8List.sublistView(seed, 2 * n, 3 * n),
      );
      return 'pk=${_toHex(pk)} sk=${_toHex(sk)}';
    case 'slhdsa_sign':
      final params = _slhSets[_require(args, 'alg')]!;
      final signature = SlhDsa.signDeterministic(
        _hex(_require(args, 'sk')),
        _hex(_require(args, 'msg')),
        params,
        context: _hex(_require(args, 'ctx')),
        allowSlowSigning: true,
      );
      return 'sig=${_toHex(signature)}';
    case 'slhdsa_verify':
      final params = _slhSets[_require(args, 'alg')]!;
      final valid = SlhDsa.verify(
        _hex(_require(args, 'pk')),
        _hex(_require(args, 'msg')),
        _hex(_require(args, 'sig')),
        params,
        context: _hex(_require(args, 'ctx')),
      );
      return 'valid=${valid ? 1 : 0}';
    default:
      throw ArgumentError('unknown command $command');
  }
}

Future<void> main() async {
  await for (final line
      in stdin.transform(utf8.decoder).transform(const LineSplitter())) {
    if (line.trim().isEmpty) {
      continue;
    }
    try {
      stdout.writeln('OK ${_dispatch(line)}');
    } catch (error) {
      final message = error.toString().replaceAll('\n', ' ');
      stdout.writeln('ERR $message');
    }
    await stdout.flush();
  }
}
