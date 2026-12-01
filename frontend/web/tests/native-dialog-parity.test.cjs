const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const read = (relative) => fs.readFileSync(path.join(root, relative), 'utf8');

test('Android app-owned alerts use the first-party Serein modal rather than platform AlertDialog', () => {
  const main = read('apps/android/app/src/main/java/io/serein/chat/MainActivity.java');
  const conversation = read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java');
  const modal = read('apps/android/app/src/main/java/io/serein/chat/SereinAlertDialog.java');
  const ui = read('apps/android/app/src/main/java/io/serein/chat/SereinUi.java');

  assert.doesNotMatch(main + conversation, /android\.app\.AlertDialog|new AlertDialog\.Builder/);
  assert.ok((main.match(/new SereinAlertDialog\.Builder/g) || []).length >= 15);
  assert.ok((conversation.match(/new SereinAlertDialog\.Builder/g) || []).length >= 10);
  assert.match(modal, /final class SereinAlertDialog extends Dialog/);
  assert.match(modal, /SEREIN · SECURE SPACE/);
  assert.match(modal, /MODAL_MAX_WIDTH_DP/);
  assert.match(modal, /setAccessibilityHeading/);
  assert.match(ui, /showStyledDialog\(SereinAlertDialog dialog, boolean destructive\)/);
});

test('iOS app-owned alerts and confirmations use the custom accessible Serein overlay', () => {
  const product = read('apps/ios/SereinChat/SereinProductView.swift');
  const onboarding = read('apps/ios/SereinChat/SereinBackupRestoreOnboarding.swift');
  const design = read('apps/ios/SereinChat/SereinDesign.swift');

  assert.doesNotMatch(product + onboarding, /\.(?:alert|confirmationDialog)\(/);
  assert.ok((product.match(/\.sereinModal\(/g) || []).length >= 10);
  assert.match(design, /struct SereinModalAction: Identifiable/);
  assert.match(design, /private struct SereinModalCard: View/);
  assert.match(design, /accessibilityAddTraits\(\.isModal\)/);
  assert.match(design, /accessibilityHidden\(isPresented\)/);
  assert.match(design, /accessibilityReduceMotion/);
  assert.match(design, /SereinTokens\.dialogRadius/);
});

test('modal width is sourced from shared generated design tokens', () => {
  const source = JSON.parse(read('design/tokens.json'));
  assert.equal(source.components.modal_max_width_dp, 520);
  assert.match(read('apps/android/app/src/main/java/io/serein/chat/SereinTokens.java'), /MODAL_MAX_WIDTH_DP = 520/);
  assert.match(read('apps/ios/SereinChat/SereinTokens.swift'), /modalMaxWidth: CGFloat = 520/);
});
