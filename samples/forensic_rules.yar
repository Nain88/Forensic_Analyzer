rule SuspiciousDownloader {
    meta:
        description = "Detects files that download and execute remote payloads"
        author = "ForensicAnalyzer Demo"
        severity = "HIGH"
    strings:
        $s1 = "DownloadString" nocase
        $s2 = "ExecutionPolicy Bypass" nocase
        $s3 = "IEX" nocase
        $s4 = "Net.WebClient" nocase
    condition:
        2 of them
}

rule BackdoorAccountCreation {
    meta:
        description = "Detects creation of backdoor admin accounts"
        severity = "CRITICAL"
    strings:
        $a1 = "net user" nocase
        $a2 = "/add" nocase
        $a3 = "localgroup Administrators" nocase
    condition:
        all of them
}

rule C2Beacon {
    meta:
        description = "Detects C2 beaconing patterns"
        severity = "HIGH"
    strings:
        $b1 = "BEACON|" nocase
        $b2 = "192.168.100.200"
    condition:
        any of them
}

rule MaliciousRegistry {
    meta:
        description = "Detects persistence via registry run keys"
        severity = "MEDIUM"
    strings:
        $r1 = "CurrentVersion\\Run" nocase
        $r2 = "reg add" nocase
    condition:
        all of them
}
