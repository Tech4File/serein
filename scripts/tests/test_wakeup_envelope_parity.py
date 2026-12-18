"""The wake-up envelope is one contract shared by four code bases.

A push carries 18 bytes: version, kind, then a 16-byte nonce. The core defines it, the browser
decodes it in a service worker, Android decodes it in a broadcast receiver, and iOS decodes it in
a PushKit handler. Nothing at compile time connects those four, so a typo in one of them is a
client that silently never rings — the failure mode that looks like "calls don't work on my
phone" and gets blamed on the server.

These checks are deliberately structural: they read the constants and the wiring, not the prose.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "crates/serein-core/src/push_ringing.rs"
ANDROID = ROOT / "apps/android/app/src/main/java/io/serein/chat/SereinRingReceiver.java"
ANDROID_CLAIM = ROOT / "apps/android/app/src/main/java/io/serein/chat/SereinRingClaim.java"
MANIFEST = ROOT / "apps/android/app/src/main/AndroidManifest.xml"
IOS = ROOT / "apps/ios/SereinChat/SereinVoipPush.swift"
IOS_PROJECT = ROOT / "apps/ios/SereinChat.xcodeproj/project.pbxproj"
SW = ROOT / "frontend/web/serein-sw.js"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class EnvelopeParityTests(unittest.TestCase):
    def test_the_core_still_defines_an_eighteen_byte_envelope(self):
        core = read(CORE)
        self.assertIn("pub const RING_PUSH_BYTES: usize = 18;", core)
        self.assertIn("pub const RING_PUSH_VERSION: u8 = 1;", core)
        self.assertIn("pub const RING_PUSH_KIND_INVITE: u8 = 1;", core)
        self.assertIn("pub const RING_PUSH_NONCE_BYTES: usize = 16;", core)

    def test_android_agrees_with_the_core(self):
        receiver = read(ANDROID)
        for declaration in (
            "int PAYLOAD_BYTES = 18;",
            "int VERSION = 1;",
            "int KIND_INVITE = 1;",
            "int NONCE_BYTES = 16;",
        ):
            self.assertIn(declaration, receiver, f"Android receiver lost {declaration!r}")
        # The receiver must hand the nonce on rather than ringing on its own: a broadcast
        # receiver has no session and cannot know who is calling.
        self.assertIn("SereinCallRinger.onWakeUp(context, wakeUp.nonceB64)", receiver)
        self.assertNotIn("startRingtone", receiver)
        self.assertNotIn("RingtoneManager", receiver)

    def test_ios_agrees_with_the_core(self):
        ios = read(IOS)
        self.assertIn("static let payloadBytes = 18", ios)
        self.assertIn("private static let payloadVersion: UInt8 = 1", ios)
        self.assertIn("private static let payloadKindInvite: UInt8 = 1", ios)
        self.assertIn("private static let nonceBytes = 16", ios)
        # Apple's rule: report before the handler returns; the claim only refines it.
        self.assertIn("completion()", ios)
        self.assertIn("reportNewIncomingCall", read(ROOT / "apps/ios/SereinChat/SereinCallKitRinger.swift"))

    def test_the_android_receiver_is_declared_and_its_claim_path_is_complete(self):
        manifest = read(MANIFEST)
        self.assertIn('android:name=".SereinRingReceiver"', manifest)
        self.assertIn('android:name="io.serein.chat.RING_PUSH"', manifest)
        receiver = read(ANDROID)
        self.assertIn('ACTION_RING_PUSH = "io.serein.chat.RING_PUSH"', receiver)
        # The claim route and the registration route are the server's, spelled the same here.
        claim = read(ANDROID_CLAIM)
        self.assertIn('/api/v1/push/ring/claim', claim)
        # The body is built from escaped literals in the Java source, so match the escaped form.
        self.assertIn('\\"platform\\":\\"android\\"', receiver)
        self.assertIn('\\"webpush\\"', receiver)
        # No provider SDK: the constraint that keeps Firebase optional.
        for forbidden in ("com.google.firebase", "com.google.android.gms", "org.unifiedpush"):
            self.assertNotIn(forbidden, receiver)
            self.assertNotIn(forbidden, claim)

    def test_the_ios_wake_up_source_is_actually_in_the_build(self):
        project = read(IOS_PROJECT)
        self.assertIn("SereinVoipPush.swift in Sources", project)
        self.assertIn("path = SereinVoipPush.swift;", project)
        # Every Swift file on disk should be in the project, or it is a file that never compiles.
        on_disk = {path.name for path in (ROOT / "apps/ios/SereinChat").glob("*.swift")}
        missing = sorted(name for name in on_disk if f"path = {name};" not in project)
        self.assertEqual(missing, [], f"Swift files not referenced by the Xcode project: {missing}")

    def test_every_client_answers_from_the_invitation_in_the_claim(self):
        """A woken client must be able to show *who* is calling.

        The hub queues `invite` for a connected device. A device that was asleep never reads that
        queue, so the only copy of the invitation it will ever get is the one in the claim reply.
        Every client must therefore hand the invitation to its own incoming-call path — not draw a
        toast, not invent a caller, not silently drop it.
        """
        server = read(ROOT / "backend/src/main.rs")
        self.assertIn("invitation: call_hub::CallEvent", server)
        self.assertIn("claim_ring_event", server)
        hub = read(ROOT / "backend/src/call_hub.rs")
        self.assertIn("pub fn claim_ring_event", hub)
        self.assertIn("delivered_rings", hub)

        web = read(ROOT / "frontend/web/web-push.js")
        self.assertIn("invitation,", web)
        app = read(ROOT / "frontend/web/app.js")
        self.assertIn("handleCallHubEvent(claimed.invitation)", app)

        android = read(ROOT / "apps/android/app/src/main/java/io/serein/chat/SereinRingClaim.java")
        self.assertIn("jsonObject(body, \"invitation\")", android)
        activity = read(ROOT / "apps/android/app/src/main/java/io/serein/chat/MainActivity.java")
        self.assertIn("openWokenInvitation", activity)
        conversation = read(ROOT / "apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java")
        self.assertIn("ring_invitation", conversation)
        self.assertIn("handleAndroidCallEvent(invitation)", conversation)

        ios = read(ROOT / "apps/ios/SereinChat/SereinAPI.swift")
        self.assertIn("validateInvitation", ios)
        coordinator = read(ROOT / "apps/ios/SereinChat/SereinCallCoordinator.swift")
        self.assertIn("offerWokenInvitation", coordinator)
        router = read(ROOT / "apps/ios/SereinChat/SereinWakeUpRouter.swift")
        # Apple's rule, and the honest one: report first, then refine or end.
        self.assertIn("self?.reportWakeUp()", router)
        self.assertIn("reportIncoming", router)
        self.assertIn("ringer.stopWakeUp(callID: reportedCallID, reason: reason)", router)
        self.assertIn("takeReportedCallID(for: event.callID)", coordinator)

    def test_the_service_worker_still_decodes_eighteen_bytes(self):
        worker = read(SW)
        self.assertRegex(worker, r"RING_PUSH_BYTES\s*=\s*18")
        self.assertRegex(worker, r"NONCE_BYTES\s*=\s*16")
        # A push that is not a wake-up must draw nothing; the copy may never promise a closed tab.
        self.assertIn("A closed tab is unreachable", read(ROOT / "frontend/web/web-push.js"))


if __name__ == "__main__":
    unittest.main()
