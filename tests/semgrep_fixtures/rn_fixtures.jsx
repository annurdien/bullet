import AsyncStorage from '@react-native-async-storage/async-storage';
import { MMKV } from 'react-native-mmkv';

async function badStorage(token) {
  // ruleid: bullet-rn-async-storage-sensitive
  await AsyncStorage.setItem('access_token', token);
  // ruleid: bullet-rn-async-storage-sensitive
  await AsyncStorage.multiSet([['refresh_token', token]]);
  // ruleid: bullet-rn-mmkv-unencrypted
  const store = new MMKV({ id: 'auth' });
  // ok: bullet-rn-mmkv-unencrypted
  const enc = new MMKV({ id: 'auth', encryptionKey: 'secret-from-keychain' });
}

function badHtml(html) {
  // ruleid: bullet-rn-eval-or-dangerous-html
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

function goodHtml(html, DOMPurify) {
  // ok: bullet-rn-eval-or-dangerous-html
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
