import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

void badStorage() {
  // ruleid: bullet-flutter-secure-storage-reset-on-error, bullet-flutter-secure-storage-missing-migrate-with-backup
  const opts = AndroidOptions(resetOnError: true);
  // ruleid: bullet-flutter-deprecated-encrypted-shared-preferences, bullet-flutter-secure-storage-missing-migrate-with-backup
  const legacy = AndroidOptions(encryptedSharedPreferences: true);
}

void badUrl() {
  // ruleid: bullet-flutter-cleartext-http-endpoint
  const endpoint = 'http://api.example.com/v1';
  // ok: bullet-flutter-cleartext-http-endpoint
  const xmlNs = 'http://www.w3.org/2000/svg';
}

void badKey() {
  // ruleid: bullet-flutter-firebase-client-api-key
  const key = 'AIzaSyA12345678901234567890123456789012';
}
