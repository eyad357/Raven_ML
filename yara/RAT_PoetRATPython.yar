rule PoetRat_Python
{
    meta:
        Author = "Nishan Maharjan"
        Description = "A yara rule to catch PoetRat python scripts"
        Data = "6th May 2020"
        // PERFORMANCE FIX (production hardening phase 1):
        // $grammer_massacre originally ended with a stray "|" creating an
        // empty alternation branch — i.e. /BADD|Bad Error Happened|/ also
        // matches the EMPTY STRING at every byte offset in the scanned file.
        // On large files (hundreds of MB) this produced hundreds of
        // millions of zero-width matches, triggering YARA's
        // "too many matches" runtime warning and consuming enough CPU time
        // to blow the per-file scan timeout, causing the ENTIRE scan
        // (all rules, not just this one) to abort with zero results.
        // Removing the trailing "|" restores normal, bounded matching with
        // no change to which real files this rule detects.
        FixNote = "Removed trailing empty-alternation branch from grammer_massacre (perf fix)"
    strings:

        // Any of the strings that stand out in the files, these are for the multiple python files, not just for a single file
        $encrptionFunction = "Affine"
        $commands = /version|ls|cd|sysinfo|download|upload|shot|cp|mv|link|register|hid|compress|jobs|exit|tasklist|taskkill/
        $domain = "dellgenius.hopto.org"
        $grammer_massacre = /BADD|Bad Error Happened/
        $mayBePresent = /self\.DIE|THE_GUID_KEY/
        $pipe_out = "Abibliophobia23"
        $shot = "shot_{0}_{1}.png"
    condition:
        3 of them        
}
