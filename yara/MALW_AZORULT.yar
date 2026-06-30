/*
    This Yara ruleset is under the GNU-GPLv2 license (http://www.gnu.org/licenses/gpl-2.0.html) and open to any user or organization, as long as you use it under this license.
*/

// COMPATIBILITY FIX (production hardening phase 1):
// The original rule imported the "cuckoo" module and OR'd a static detection
// path with cuckoo.sync.mutex(...) — a Cuckoo Sandbox dynamic-analysis
// signal. The "cuckoo" module is not part of standard yara-python; it only
// exists inside Cuckoo Sandbox's own bundled YARA build, which this engine
// does not use. Compiling the original rule against standard yara-python
// fails with "invalid field name 'sync'" because the module's `sync`
// submodule is undefined outside that environment.
//
// This engine performs static analysis only (no sandbox execution), so the
// cuckoo.sync.mutex(...) branch could never evaluate true here regardless —
// it was dead code in this context, not a working detection path. Removing
// the "import cuckoo" line and the mutex-name branch does not reduce this
// engine's detection capability; it removes a condition that was already
// permanently inert, while preserving 100% of the original static
// detection logic (MZ header + custom base64 alphabet + dropped artifact
// filenames + code constants).
//
// If Cuckoo Sandbox integration is added to this engine in the future, the
// mutex-name check can be reintroduced as a separate behavioral-detection
// rule fed by sandbox telemetry, rather than mixed into a static YARA rule.

rule Windows_Malware : Azorult_V2
    {
            meta:
                    author = "Xylitol xylitol@temari.fr"
                    date = "2017-09-30"
                    description = "Match first two bytes, strings, and parts of routines present in Azorult"
                    reference = "http://www.kernelmode.info/forum/viewtopic.php?f=16&t=4819&p=30867"
                    // May only the challenge guide you
                    compat_note = "cuckoo.sync.mutex() dynamic-analysis branch removed; static detection preserved in full"
            strings:
                    $mz = {4D 5A}
                    $string1 = "ST234LMUV56CklAopq78Brstuvwxyz01NOPQRmGHIJKWXYZabcdefgDEFhijn9+/" wide ascii // Azorult custom base64-like alphabet
                    $string2 = "SYSInfo.txt"
                    $string3 = "CookieList.txt"
                    $string4 = "Passwords.txt"
                    $constant1 = {85 C0 74 40 85 D2 74 31 53 56 57 89 C6 89 D7 8B 4F FC 57} // Azorult grabs .txt and .dat files from Desktop
                    $constant2 = {68 ?? ?? ?? ?? FF 75 FC 68 ?? ?? ?? ?? 8D 45 F8 BA 03 00} // Portion of code from Azorult self-delete function
            condition:
                    $mz at 0 and all of ($string*) and ($constant1 or $constant2)
    }
