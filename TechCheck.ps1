#requires -Version 5.1
<#
    TechCheck 1.0  -  כלי בדיקות לטכנאי מחשבים (Windows)

    מה זה עושה: סורק את המחשב, מציג את המצב בלשוניות, ומפיק דוח HTML בעברית
                שטכנאי יכול למסור ללקוח: סיכום בשפה פשוטה, ממצאים, המלצות,
                ואחריהם נספח טכני מלא.
    מה זה לא עושה: לא משנה הגדרות, לא מוחק, לא מתקין, לא מתקן, לא שולח מידע לשום מקום.
    נייד: אפשר להריץ אותו מתיקייה או מדיסק USB. הוא לא כותב לשום מקום מלבד תיקיית
           הדוחות (ליד הקובץ, ואם אין הרשאה - בתיקייה זמנית).

    הרצה:
        TechCheck.exe                              ממשק גרפי
        powershell -File TechCheck.ps1 -Cli        איסוף מלא + דוח (ללא ממשק)

    הערה: כל קריאה ל-WMI/CIM עטופה ב-try/catch. אם משהו לא זמין (הרשאות, חומרה
          שלא חושפת חיישן), הכלי ממשיך ומסמן "לא זמין" במקום ליפול.
#>

[CmdletBinding()]
param(
    [switch]$Cli,
    [string]$OutDir,
    [switch]$NoOpen,
    [string]$Customer = '',
    [string]$Technician = '',
    [string]$JobId = ''
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$script:AppTitle     = 'TechCheck - בדיקת מחשב לטכנאי'
# Version comes from the exe (version.txt -> csproj -> file version) so the app, the exe, the
# report and the release tag cannot drift apart. The literal is the fallback for a source run
# through Start.bat, and CI keeps it equal to version.txt.
$script:Version      = if (-not [string]::IsNullOrWhiteSpace($env:TECHCHECK_VERSION)) { $env:TECHCHECK_VERSION } else { '1.1' }
$script:ReadOnlyNote = 'קריאה בלבד: הכלי לא משנה הגדרות, לא מוחק קבצים ולא מתקין דבר.'
$script:Data         = @{}
$script:Findings     = New-Object System.Collections.ArrayList
$script:Errors       = New-Object System.Collections.ArrayList
$script:Collected    = @{}
$script:LogPath      = $null
$script:UI           = @{}
$script:Customer     = $Customer
$script:Technician   = $Technician
$script:JobId        = $JobId

function Test-WritableFolder {
    param([string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop | Out-Null }
        $probe = Join-Path -Path $Path -ChildPath ('.tc-' + [Guid]::NewGuid().ToString('N') + '.tmp')
        Set-Content -LiteralPath $probe -Value 'x' -ErrorAction Stop
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
        return $true
    } catch { return $false }
}

# תיקיית דוחות: משתנה סביבה מה-EXE, אחרת ליד הקובץ, ואם אין הרשאה - תיקייה זמנית
if ([string]::IsNullOrWhiteSpace($OutDir) -and -not [string]::IsNullOrWhiteSpace($env:TECHCHECK_OUTDIR)) { $OutDir = $env:TECHCHECK_OUTDIR }
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $baseDir = $PSScriptRoot
    if ([string]::IsNullOrWhiteSpace($baseDir)) { $baseDir = (Get-Location).Path }
    $OutDir = Join-Path -Path $baseDir -ChildPath 'Reports'
}
if (-not (Test-WritableFolder $OutDir)) {
    $OutDir = Join-Path -Path $env:TEMP -ChildPath 'TechCheck\Reports'
    if (-not (Test-WritableFolder $OutDir)) { $OutDir = $env:TEMP }
}
$script:OutDir = $OutDir

# ============================================================
#  עזרים
# ============================================================

function Write-Log {
    param([string]$Message)
    try {
        if (-not $script:LogPath) {
            if (-not (Test-Path -LiteralPath $script:OutDir)) {
                New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null
            }
            $script:LogPath = Join-Path -Path $script:OutDir -ChildPath 'techcheck.log'
        }
        $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
        Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
    } catch { }
}

function Try-Collect {
    param(
        [scriptblock]$Action,
        [string]$Label = 'collect'
    )
    try {
        return (& $Action)
    } catch {
        $msg = $_.Exception.Message
        $null = $script:Errors.Add(('{0}: {1}' -f $Label, $msg))
        Write-Log ('{0} failed: {1}' -f $Label, $msg)
        return $null
    }
}

function Esc {
    param($Text)
    if ($null -eq $Text) { return '' }
    $s = [string]$Text
    if ($s.Length -eq 0) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($s)
}

function Fmt-Bytes {
    param($Bytes, [int]$Decimals = 1)
    if ($null -eq $Bytes) { return '-' }
    try { $b = [double]$Bytes } catch { return '-' }
    if ($b -le 0) { return '0 B' }
    $units = @('B', 'KB', 'MB', 'GB', 'TB', 'PB')
    $i = 0
    $v = $b
    while ($v -ge 1024 -and $i -lt ($units.Count - 1)) { $v = $v / 1024; $i++ }
    $fmt = '{0:N' + $Decimals + '} {1}'
    return ([string][char]0x200E + ($fmt -f $v, $units[$i]))
}

function Fmt-Num {
    param($Value, [int]$Decimals = 1, [string]$Suffix = '')
    if ($null -eq $Value) { return '-' }
    try {
        $fmt = '{0:N' + $Decimals + '}'
        $s = $fmt -f [double]$Value
    } catch { return '-' }
    if ($Suffix) { return ($s + ' ' + $Suffix) }
    return $s
}

# תו LRM (U+200E) לפני ערך מספרי עם יחידה באנגלית, כדי שיוצג נכון בסביבה RTL
function Ltr {
    param($Text)
    if ($null -eq $Text) { return '' }
    return ([string][char]0x200E + [string]$Text)
}

function Get-HealthName {
    param($Value)
    $v = [string]$Value
    if ([string]::IsNullOrWhiteSpace($v)) { return 'לא ידוע' }
    switch ($v) {
        'Healthy'   { return 'תקין' }
        'Warning'   { return 'אזהרה' }
        'Unhealthy' { return 'תקול' }
        'Unknown'   { return 'לא ידוע' }
        default     { return $v }
    }
}

function Fmt-SensorValue {
    param($Value, [string]$Unit)
    $dec = 1
    if ($Unit -eq 'RPM') { $dec = 0 }
    $s = Fmt-Num $Value $dec
    if ($Unit -eq '%' -or $Unit -eq '°C') { return (Ltr ($s + $Unit)) }
    if ([string]::IsNullOrWhiteSpace($Unit)) { return (Ltr $s) }
    return (Ltr ($s + ' ' + $Unit))
}

function Fmt-UptimeShort {
    param($Span)
    if ($null -eq $Span) { return '-' }
    try {
        $t = [TimeSpan]$Span
        if ($t.TotalDays -ge 1) { return ('{0} ימים {1} שעות' -f $t.Days, $t.Hours) }
        return ('{0} שעות {1} דקות' -f $t.Hours, $t.Minutes)
    } catch { return '-' }
}

function Fmt-Date {
    param($Value)
    if ($null -eq $Value) { return '-' }
    try { return ([datetime]$Value).ToString('dd/MM/yyyy HH:mm') } catch { return '-' }
}

function Fmt-DateOnly {
    param($Value)
    if ($null -eq $Value) { return '-' }
    try { return ([datetime]$Value).ToString('dd/MM/yyyy') } catch { return '-' }
}

function Get-ServiceStateName {
    param($State)
    $v = [string]$State
    if ($v -eq 'Running') { return 'פעיל' }
    if ($v -eq 'Stopped') { return 'מופסק' }
    if ($v -eq 'Paused') { return 'מושהה' }
    if ($v -eq 'StartPending') { return 'בהפעלה' }
    if ($v -eq 'StopPending') { return 'בעצירה' }
    return $v
}

function Fmt-Uptime {
    param($Span)
    if ($null -eq $Span) { return '-' }
    try {
        $t = [TimeSpan]$Span
        return ('{0} ימים, {1} שעות, {2} דקות' -f $t.Days, $t.Hours, $t.Minutes)
    } catch { return '-' }
}

function Test-Admin {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object System.Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Test-TcpPort {
    param([string]$TargetHost, [int]$Port = 443, [int]$TimeoutMs = 1500)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $iar = $client.BeginConnect($TargetHost, $Port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if (-not $ok) { return [pscustomobject]@{ Ok = $false; Ms = $TimeoutMs } }
        $client.EndConnect($iar)
        $sw.Stop()
        return [pscustomobject]@{ Ok = $true; Ms = [int]$sw.ElapsedMilliseconds }
    } catch {
        return [pscustomobject]@{ Ok = $false; Ms = -1 }
    } finally {
        try { $client.Close() } catch { }
    }
}

function Add-Finding {
    param(
        [ValidateSet('red', 'amber', 'green', 'info')][string]$Level,
        [string]$Area,
        [string]$Text,
        [string]$Plain = '',
        [string]$Fix = '',
        [string]$Detail = ''
    )
    $null = $script:Findings.Add([pscustomobject]@{
        Level  = $Level
        Area   = $Area
        Text   = $Text
        Plain  = $Plain
        Fix    = $Fix
        Detail = $Detail
    })
}

function Get-FindingWeight {
    param([string]$Level)
    switch ($Level) {
        'red'   { return 0 }
        'amber' { return 1 }
        'info'  { return 2 }
        'green' { return 3 }
        default { return 4 }
    }
}

function Get-SortedFindings {
    return @($script:Findings | Sort-Object -Property @{ Expression = { Get-FindingWeight $_.Level } })
}

# ============================================================
#  הרחבה עתידית: פעולות (לא בשימוש בגרסה 1)
#  גרסה 1 היא קריאה בלבד. כל פעולה שתתווסף בהמשך (סיום תהליך,
#  ניקוי קבצים, ניטרול פריט אתחול) צריכה לעבור דרך הפונקציה הזו:
#  היא מבקשת אישור מפורש מהמשתמש ומחזירה $true רק אם הוא אישר.
# ============================================================

function Invoke-ConfirmedAction {
    param(
        [string]$Title,
        [string]$Message,
        [scriptblock]$Action
    )
    if (-not $Action) { return $false }
    Add-Type -AssemblyName System.Windows.Forms
    $answer = [System.Windows.Forms.MessageBox]::Show(
        ($Message + "`r`n`r`nהפעולה תשנה משהו במחשב. להמשיך?"),
        $Title,
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button2)
    if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) {
        Write-Log ('action cancelled: ' + $Title)
        return $false
    }
    try {
        & $Action
        Write-Log ('action done: ' + $Title)
        return $true
    } catch {
        Write-Log ('action failed: ' + $Title + ' - ' + $_.Exception.Message)
        return $false
    }
}

# ============================================================
#  איסוף: מערכת
# ============================================================

function Collect-System {
    $s = @{}
    $os = Try-Collect { Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } 'Win32_OperatingSystem'
    $cs = Try-Collect { Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop } 'Win32_ComputerSystem'

    $s.ComputerName = $env:COMPUTERNAME
    $s.UserName     = $env:USERNAME
    $s.UserDomain   = $env:USERDOMAIN
    $s.IsAdmin      = Test-Admin
    $s.PsVersion    = $PSVersionTable.PSVersion.ToString()

    if ($os) {
        $s.OsCaption    = $os.Caption
        $s.OsVersion    = $os.Version
        $s.OsBuild      = [string]$os.BuildNumber
        $s.InstallDate  = $os.InstallDate
        $s.LastBoot     = $os.LastBootUpTime
        $s.TotalRam     = [double]$os.TotalVisibleMemorySize * 1KB
        $s.FreeRam      = [double]$os.FreePhysicalMemory * 1KB
        $s.OsArch       = $os.OSArchitecture
        if ($os.LastBootUpTime) { $s.UpTime = (Get-Date) - [datetime]$os.LastBootUpTime }
    }

    if ($cs) {
        $s.Manufacturer        = $cs.Manufacturer
        $s.Model               = $cs.Model
        $s.Domain              = $cs.Domain
        $s.LogicalProcessors   = $cs.NumberOfLogicalProcessors
        $s.PhysicalProcessors  = $cs.NumberOfProcessors
        $s.PcSystemType        = $cs.PCSystemType
        $s.TotalPhysicalMemory = $cs.TotalPhysicalMemory
    }

    $s.DisplayVersion = Try-Collect { (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name DisplayVersion -ErrorAction Stop).DisplayVersion } 'DisplayVersion'
    $s.ProductName    = Try-Collect { (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name ProductName -ErrorAction Stop).ProductName } 'ProductName'
    $s.TimeZone       = Try-Collect { (Get-TimeZone).DisplayName } 'TimeZone'

    if ($s.TotalRam -and $s.TotalRam -gt 0) {
        $s.RamUsedPct = [math]::Round(100 - (($s.FreeRam / $s.TotalRam) * 100), 1)
    } else {
        $s.RamUsedPct = $null
    }

    if ($s.RamUsedPct -ne $null) {
        if ($s.RamUsedPct -ge 90) {
            Add-Finding 'red' 'מערכת' ('זיכרון ה-RAM כמעט מלא: {0}% בשימוש' -f $s.RamUsedPct) 'הזיכרון של המחשב כמעט מלא, ולכן הוא מגיב לאט ונתקע כשפותחים כמה תוכניות.' 'לסגור תוכניות מיותרות או להוסיף זיכרון'
        } elseif ($s.RamUsedPct -ge 80) {
            Add-Finding 'amber' 'מערכת' ('זיכרון ה-RAM בשימוש גבוה: {0}%' -f $s.RamUsedPct) 'הזיכרון בשימוש גבוה. עוד קצת עומס והמחשב יתחיל להתקע.' 'לבדוק אילו תוכניות צורכות זיכרון'
        }
    }

    if ($s.UpTime -and $s.UpTime.TotalDays -ge 30) {
        Add-Finding 'info' 'מערכת' ('המחשב דלוק ברצף {0} ימים, כדאי אתחול' -f $s.UpTime.Days) 'המחשב דלוק ברצף הרבה ימים. אתחול מסדר עדכונים ומשחרר זיכרון.' 'לאתחל את המחשב'
    }

    if (-not $s.IsAdmin) {
        Add-Finding 'info' 'הרשאות' 'הכלי רץ ללא הרשאת מנהל: חלק מנתוני החומרה, ה-SMART והמאווררים לא יהיו זמינים' 'הבדיקה רצה בלי הרשאת מנהל, ולכן חלק מהנתונים לא נאספו.' 'להריץ שוב כמנהל לקבלת תמונה מלאה'
    }

    return $s
}

# ============================================================
#  איסוף: אחסון
# ============================================================

function Collect-Storage {
    $r = @{}
    $r.Volumes = @()
    $r.Disks   = @()
    $r.Smart   = @()

    $vols = Try-Collect { Get-Volume -ErrorAction Stop } 'Get-Volume'
    if ($vols) {
        $wanted = @('Fixed', 'Removable')
        foreach ($v in ($vols | Where-Object { $wanted -contains [string]$_.DriveType } | Sort-Object DriveLetter)) {
            $size = 0
            $free = 0
            if ($v.Size) { $size = [double]$v.Size }
            if ($v.SizeRemaining) { $free = [double]$v.SizeRemaining }
            $usedPct = 0
            if ($size -gt 0) { $usedPct = [math]::Round((($size - $free) / $size) * 100, 1) }
            $letter = '-'
            if ($v.DriveLetter) { $letter = ([string]$v.DriveLetter) + ':' }
            $r.Volumes += [pscustomobject]@{
                Letter   = $letter
                Label    = [string]$v.FileSystemLabel
                Fs       = [string]$v.FileSystem
                Type     = [string]$v.DriveType
                Size     = $size
                Free     = $free
                UsedPct  = $usedPct
                Health   = [string]$v.HealthStatus
            }
        }
    } else {
        $lds = Try-Collect { Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction Stop } 'Win32_LogicalDisk'
        if ($lds) {
            foreach ($v in $lds) {
                $size = [double]$v.Size
                $free = [double]$v.FreeSpace
                $usedPct = 0
                if ($size -gt 0) { $usedPct = [math]::Round((($size - $free) / $size) * 100, 1) }
                $r.Volumes += [pscustomobject]@{
                    Letter  = [string]$v.DeviceID
                    Label   = [string]$v.VolumeName
                    Fs      = [string]$v.FileSystem
                    Type    = 'Fixed'
                    Size    = $size
                    Free    = $free
                    UsedPct = $usedPct
                    Health  = 'Unknown'
                }
            }
        }
    }

    $pd = Try-Collect { Get-PhysicalDisk -ErrorAction Stop } 'Get-PhysicalDisk'
    if ($pd) {
        foreach ($d in $pd) {
            $rel = $null
            try { $rel = Get-StorageReliabilityCounter -PhysicalDisk $d -ErrorAction Stop } catch { }
            $item = [pscustomobject]@{
                Name     = [string]$d.FriendlyName
                Media    = [string]$d.MediaType
                Bus      = [string]$d.BusType
                Size     = [double]$d.Size
                Health   = [string]$d.HealthStatus
                OpStatus = (@($d.OperationalStatus) -join ', ')
                Wear     = $null
                Temp     = $null
                Hours    = $null
                ReadErr  = $null
                WriteErr = $null
            }
            if ($rel) {
                if ($null -ne $rel.Wear) { $item.Wear = [int]$rel.Wear }
                if ($null -ne $rel.Temperature) { $item.Temp = [int]$rel.Temperature }
                if ($null -ne $rel.PowerOnHours) { $item.Hours = [int64]$rel.PowerOnHours }
                if ($null -ne $rel.ReadErrorsTotal) { $item.ReadErr = [int64]$rel.ReadErrorsTotal }
                if ($null -ne $rel.WriteErrorsTotal) { $item.WriteErr = [int64]$rel.WriteErrorsTotal }
            }
            $r.Disks += $item
        }
    }

    $smart = Try-Collect { Get-CimInstance -Namespace 'root/wmi' -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction Stop } 'SMART'
    if ($smart) {
        foreach ($sm in $smart) {
            $r.Smart += [pscustomobject]@{
                Instance      = [string]$sm.InstanceName
                PredictFailure = [bool]$sm.PredictFailure
                Reason        = [string]$sm.Reason
            }
        }
    }

    # ממצאים
    foreach ($v in $r.Volumes) {
        if ($v.Size -le 0) { continue }
        if ($v.UsedPct -ge 92) {
            Add-Finding 'red' 'אחסון' ('כונן {0} כמעט מלא: {1}% בשימוש, פנוי {2}' -f $v.Letter, $v.UsedPct, (Fmt-Bytes $v.Free)) ('הכונן {0} כמעט מלא. מחשב עם דיסק מלא נהיה איטי ולא מצליח להתקין עדכונים.' -f $v.Letter) 'לפנות מקום בכונן או להוסיף מקום'
        } elseif ($v.UsedPct -ge 85) {
            Add-Finding 'amber' 'אחסון' ('כונן {0} מתמלא: {1}% בשימוש, פנוי {2}' -f $v.Letter, $v.UsedPct, (Fmt-Bytes $v.Free)) ('הכונן {0} מתמלא. כדאי לפנות מקום לפני שהוא ייגמר.' -f $v.Letter) 'לפנות קבצים שאין בהם צורך'
        }
        if ($v.Health -and $v.Health -ne 'Healthy' -and $v.Health -ne 'Unknown') {
            Add-Finding 'red' 'אחסון' ('כונן {0} מדווח על מצב {1}' -f $v.Letter, $v.Health) ('הכונן {0} מדווח על תקלה. זה סימן לכונן שמתקלקל.' -f $v.Letter) 'לגבות את הנתונים ולשקול החלפת כונן'
        }
    }

    foreach ($d in $r.Disks) {
        if ($d.Health -and $d.Health -ne 'Healthy' -and $d.Health -ne 'Unknown') {
            Add-Finding 'red' 'אחסון' ('דיסק {0} מדווח על מצב {1} ({2})' -f $d.Name, $d.Health, $d.OpStatus) 'אחד הכוננים במחשב מדווח על תקלה.' 'לגבות מיד ולבדוק החלפת כונן'
        }
        if ($null -ne $d.Wear) {
            if ($d.Wear -ge 80) {
                Add-Finding 'red' 'אחסון' ('דיסק {0}: שחיקה {1}% - הגיע לזמן החלפה' -f $d.Name, $d.Wear) ('הכונן כבר שחוק ({0}%). הוא עדיין עובד, אבל עלול להפסיק לעבוד.' -f $d.Wear) 'לתכנן החלפת כונן ולגבות את הנתונים'
            } elseif ($d.Wear -ge 60) {
                Add-Finding 'amber' 'אחסון' ('דיסק {0}: שחיקה {1}% - כדאי לתכנן החלפה' -f $d.Name, $d.Wear) ('הכונן נשחק ({0}%). עדיין עובד, אבל כדאי לתכנן החלפה.' -f $d.Wear) 'לגבות ולתכנן החלפה'
            }
        }
        if ($null -ne $d.Temp -and $d.Temp -ge 70) {
            Add-Finding 'amber' 'אחסון' ('דיסק {0} חם: {1}°C' -f $d.Name, $d.Temp) ('הכונן מתחמם ({0}°C). חום גבוה מקצר את חיי הכונן.' -f $d.Temp) 'לבדוק אוורור במארז'
        }
        if ($null -ne $d.ReadErr -and $d.ReadErr -gt 0) {
            Add-Finding 'amber' 'אחסון' ('דיסק {0}: {1} שגיאות קריאה' -f $d.Name, $d.ReadErr) 'הכונן דיווח על שגיאות קריאה. זה סימן מוקדם לבעיה.' 'לגבות ולבדוק את הכונן'
        }
    }

    foreach ($sm in $r.Smart) {
        if ($sm.PredictFailure) {
            Add-Finding 'red' 'אחסון' ('SMART מדווח על כשל צפוי בדיסק ({0})' -f $sm.Instance) 'הכונן עצמו מדווח שהוא עומד להיכשל.' 'לגבות מיד ולהחליף כונן'
        }
    }

    if ($r.Disks.Count -gt 0 -and $null -eq $r.Disks[0].Wear) {
        $r.Note = 'נתוני שחיקה וטמפרטורה (Wear/Temperature) זמינים רק בהרצה כמנהל ועל דיסקים שחושפים את הנתון.'
    } else {
        $r.Note = ''
    }

    return $r
}

# ============================================================
#  איסוף: חומרה
# ============================================================

function Get-MemoryTypeName {
    param($Code)
    if ($null -eq $Code) { return '-' }
    $map = @{
        20 = 'DDR'
        21 = 'DDR2'
        22 = 'DDR2 FB-DIMM'
        24 = 'DDR3'
        26 = 'DDR4'
        27 = 'LPDDR'
        28 = 'LPDDR2'
        29 = 'LPDDR3'
        30 = 'LPDDR4'
        34 = 'DDR5'
        35 = 'LPDDR5'
        0  = 'לא ידוע'
    }
    $k = [int]$Code
    if ($map.ContainsKey($k)) { return $map[$k] }
    return ('סוג {0}' -f $k)
}

function Get-FormFactorName {
    param($Code)
    if ($null -eq $Code) { return '-' }
    $map = @{
        8  = 'DIMM'
        12 = 'SODIMM'
        13 = 'SRIMM'
        11 = 'RIMM'
        0  = 'לא ידוע'
    }
    $k = [int]$Code
    if ($map.ContainsKey($k)) { return $map[$k] }
    return ('צורה {0}' -f $k)
}

function Get-PnpErrorName {
    param($Code)
    $map = @{
        1  = 'התקן לא מוגדר נכון'
        3  = 'דרייבר פגום'
        10 = 'התקן לא מצליח לעלות'
        12 = 'אין משאבים פנויים'
        14 = 'צריך הפעלה מחדש'
        18 = 'יש להתקין את הדרייבר מחדש'
        19 = 'רישום פגום'
        21 = 'מערכת ממתינה להסרה'
        22 = 'התקן מושבת'
        24 = 'התקן חסר או פגום'
        28 = 'לא הותקן דרייבר'
        31 = 'טעינת הדרייבר נכשלה'
        32 = 'שירות הדרייבר מושבת'
        37 = 'הדרייבר לא אותחל'
        39 = 'הדרייבר פגום או חסר'
        43 = 'התקן דיווח על תקלה'
        45 = 'התקן לא מחובר כרגע'
    }
    $k = 0
    try { $k = [int]$Code } catch { return [string]$Code }
    if ($map.ContainsKey($k)) { return ('{0} ({1})' -f $map[$k], $k) }
    return ('קוד שגיאה {0}' -f $k)
}

function Collect-Hardware {
    $h = @{}
    $h.RamModules      = @()
    $h.Gpus            = @()
    $h.Nics            = @()
    $h.ProblemDevices  = @()
    $h.RamSlotsTotal   = $null
    $h.RamSlotsUsed    = $null
    $h.Battery         = $null

    $cpu = Try-Collect { Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop } 'Win32_Processor'
    if ($cpu) {
        $c = @($cpu)[0]
        $h.Cpu = [pscustomobject]@{
            Name          = ([string]$c.Name).Trim()
            Cores         = $c.NumberOfCores
            Threads       = $c.NumberOfLogicalProcessors
            MaxClockMHz   = $c.MaxClockSpeed
            Socket        = [string]$c.SocketDesignation
            Manufacturer  = [string]$c.Manufacturer
            Virtualization = [string]$c.VirtualizationFirmwareEnabled
        }
    }

    $board = Try-Collect { Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop } 'Win32_BaseBoard'
    if ($board) {
        $h.Board = [pscustomobject]@{
            Manufacturer = [string]$board.Manufacturer
            Product      = [string]$board.Product
            Version      = [string]$board.Version
            Serial       = [string]$board.SerialNumber
        }
    }

    $bios = Try-Collect { Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop } 'Win32_BIOS'
    if ($bios) {
        $h.Bios = [pscustomobject]@{
            Manufacturer = [string]$bios.Manufacturer
            Version      = [string]$bios.SMBIOSBIOSVersion
            ReleaseDate  = $bios.ReleaseDate
            Serial       = [string]$bios.SerialNumber
        }
    }

    $cs = Try-Collect { Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop } 'Win32_ComputerSystem'
    if ($cs) {
        $h.SystemModel = ('{0} {1}' -f $cs.Manufacturer, $cs.Model).Trim()
        $h.IsLaptop = ($cs.PCSystemType -eq 2)
    }

    $mem = Try-Collect { Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction Stop } 'Win32_PhysicalMemory'
    if ($mem) {
        foreach ($m in $mem) {
            $capGb = 0
            if ($m.Capacity) { $capGb = [math]::Round(([double]$m.Capacity / 1GB), 0) }
            $h.RamModules += [pscustomobject]@{
                Slot         = [string]$m.DeviceLocator
                SizeGB       = $capGb
                SpeedMHz     = $m.Speed
                ConfiguredMHz = $m.ConfiguredClockSpeed
                Type         = (Get-MemoryTypeName $m.SMBIOSMemoryType)
                FormFactor   = (Get-FormFactorName $m.FormFactor)
                Manufacturer = [string]$m.Manufacturer
                PartNumber   = ([string]$m.PartNumber).Trim()
            }
        }
        $h.RamSlotsUsed = $h.RamModules.Count
    }

    $arr = Try-Collect { Get-CimInstance -ClassName Win32_PhysicalMemoryArray -ErrorAction Stop } 'Win32_PhysicalMemoryArray'
    if ($arr) {
        $total = 0
        foreach ($a in $arr) { if ($a.MemoryDevices) { $total = $total + [int]$a.MemoryDevices } }
        if ($total -gt 0) { $h.RamSlotsTotal = $total }
    }

    $gpus = Try-Collect { Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop } 'Win32_VideoController'
    if ($gpus) {
        foreach ($g in $gpus) {
            $h.Gpus += [pscustomobject]@{
                Name         = [string]$g.Name
                DriverVersion = [string]$g.DriverVersion
                DriverDate   = $g.DriverDate
                AdapterRam   = $g.AdapterRAM
                Resolution   = ('{0}x{1} @ {2}Hz' -f $g.CurrentHorizontalResolution, $g.CurrentVerticalResolution, $g.CurrentRefreshRate)
                Status       = [string]$g.Status
            }
        }
    }

    $nics = Try-Collect { Get-CimInstance -ClassName Win32_NetworkAdapter -ErrorAction Stop } 'Win32_NetworkAdapter'
    if ($nics) {
        foreach ($n in ($nics | Where-Object { $_.PhysicalAdapter })) {
            $h.Nics += [pscustomobject]@{
                Name      = [string]$n.Name
                Mac       = [string]$n.MACAddress
                SpeedBps  = $n.Speed
                NetEnabled = $n.NetEnabled
                Type      = [string]$n.AdapterType
            }
        }
    }

    $bat = Try-Collect { Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop } 'Win32_Battery'
    if ($bat) {
        $b = @($bat)[0]
        $design = $null
        $full   = $null
        $cycles = $null
        try { $design = (Get-CimInstance -Namespace 'root/wmi' -ClassName BatteryStaticData -ErrorAction Stop | Select-Object -First 1).DesignedCapacity } catch { }
        try { $full = (Get-CimInstance -Namespace 'root/wmi' -ClassName BatteryFullChargedCapacity -ErrorAction Stop | Select-Object -First 1).FullChargedCapacity } catch { }
        try { $cycles = (Get-CimInstance -Namespace 'root/wmi' -ClassName BatteryCycleCount -ErrorAction Stop | Select-Object -First 1).CycleCount } catch { }
        $wear = $null
        if ($design -and $full -and [double]$design -gt 0) {
            $wear = [math]::Round(100 - (([double]$full / [double]$design) * 100), 0)
        }
        $h.Battery = [pscustomobject]@{
            Name        = [string]$b.Name
            ChargePct   = $b.EstimatedChargeRemaining
            Status      = [string]$b.BatteryStatus
            DesignMWh   = $design
            FullMWh     = $full
            WearPct     = $wear
            Cycles      = $cycles
        }
        if ($wear -ne $null -and $wear -ge 30) {
            Add-Finding 'amber' 'חומרה' ('בלאי סוללה {0}% - זמן הסוללה התקצר' -f $wear) ('הסוללה נשחקה ({0}%). זמן העבודה בלי חשמל התקצר.' -f $wear) 'להחליף סוללה אם המחשב משמש נייד'
        }
    }

    $pnp = Try-Collect { Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction Stop } 'Win32_PnPEntity'
    if ($pnp) {
        foreach ($p in ($pnp | Where-Object { $_.ConfigManagerErrorCode -ne 0 })) {
            $h.ProblemDevices += [pscustomobject]@{
                Name    = [string]$p.Name
                Class   = [string]$p.PNPClass
                Code    = [int]$p.ConfigManagerErrorCode
                Meaning = (Get-PnpErrorName $p.ConfigManagerErrorCode)
                DeviceId = [string]$p.DeviceID
            }
        }
        foreach ($p in $h.ProblemDevices) {
            $lvl = 'amber'
            if ($p.Code -eq 28 -or $p.Code -eq 43 -or $p.Code -eq 10) { $lvl = 'red' }
            Add-Finding $lvl 'התקנים' ('{0}: {1}' -f $p.Name, $p.Meaning) ('יש התקן במחשב שלא עובד כמו שצריך: {0}.' -f $p.Name) 'להתקין דרייבר או לבדוק את ההתקן'
        }
    }

    if ($h.RamSlotsTotal -and $h.RamSlotsUsed -and $h.RamSlotsTotal -gt $h.RamSlotsUsed) {
        Add-Finding 'info' 'חומרה' ('יש {0} חריצי זיכרון פנויים מתוך {1} - אפשר להרחיב RAM' -f ($h.RamSlotsTotal - $h.RamSlotsUsed), $h.RamSlotsTotal) 'יש חריצי זיכרון פנויים, אפשר להרחיב את הזיכרון בעתיד.' ''
    }

    return $h
}


# ============================================================
#  איסוף: קירור ומאווררים
# ============================================================

function Collect-Cooling {
    $c = @{}
    $c.Available = $false
    $c.Source    = ''
    $c.Sensors   = @()
    $c.Note      = ''

    $namespaces = @('root/LibreHardwareMonitor', 'root/OpenHardwareMonitor')
    $classNames = @('Sensor', 'Sensors')
    foreach ($ns in $namespaces) {
        foreach ($cls in $classNames) {
            $sensors = $null
            try { $sensors = Get-CimInstance -Namespace $ns -ClassName $cls -ErrorAction Stop } catch { $sensors = $null }
            if ($sensors) {
                $list = @()
                foreach ($s in $sensors) {
                    $type = [string]$s.SensorType
                    if ($type -ne 'Temperature' -and $type -ne 'Fan' -and $type -ne 'Power' -and $type -ne 'Load') { continue }
                    $list += [pscustomobject]@{
                        Type  = $type
                        Name  = [string]$s.Name
                        Value = $s.Value
                        Min   = $s.Min
                        Max   = $s.Max
                    }
                }
                if ($list.Count -gt 0) {
                    $c.Available = $true
                    $c.Source    = $ns
                    $c.Sensors   = @($list | Sort-Object -Property Type, Name)
                    break
                }
            }
        }
        if ($c.Available) { break }
    }

    if (-not $c.Available) {
        # גיבוי: אזור טרמי של ACPI, לרוב לא מדויק אבל עדיף מכלום
        $tz = $null
        try { $tz = Get-CimInstance -Namespace 'root/wmi' -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop } catch { $tz = $null }
        if ($tz) {
            $list = @()
            $i = 0
            foreach ($t in $tz) {
                $i++
                $celsius = [math]::Round((([double]$t.CurrentTemperature / 10) - 273.15), 1)
                if ($celsius -gt 0 -and $celsius -lt 120) {
                    $list += [pscustomobject]@{
                        Type  = 'Temperature'
                        Name  = ('אזור טרמי ACPI {0}' -f $i)
                        Value = $celsius
                        Min   = $null
                        Max   = $null
                    }
                }
            }
            if ($list.Count -gt 0) {
                $c.Available = $true
                $c.Source    = 'ACPI'
                $c.Sensors   = $list
            }
        }
    }

    if ($c.Available) {
        $temps = @($c.Sensors | Where-Object { $_.Type -eq 'Temperature' -and $null -ne $_.Value })
        $max = 0
        foreach ($t in $temps) { if ([double]$t.Value -gt $max) { $max = [double]$t.Value } }
        if ($max -ge 95) {
            Add-Finding 'red' 'קירור' ('טמפרטורה גבוהה מאוד: {0}°C' -f $max) ('המחשב מתחמם מאוד ({0}°C). חום כזה מאיט את המחשב ומקצר את חיי החלקים.' -f $max) 'לנקות אבק ולבדוק מאווררים'
        } elseif ($max -ge 85) {
            Add-Finding 'amber' 'קירור' ('טמפרטורה גבוהה: {0}°C' -f $max) ('המחשב מתחמם ({0}°C).' -f $max) 'לנקות אבק מהמחשב'
        }
        $fans = @($c.Sensors | Where-Object { $_.Type -eq 'Fan' })
        if ($fans.Count -gt 0) {
            $running = @($fans | Where-Object { $_.Value -and [double]$_.Value -gt 0 })
            if ($running.Count -eq 0 -and $max -ge 70) {
                Add-Finding 'red' 'קירור' 'הטמפרטורה גבוהה ואף מאוורר לא מסתובב - לבדוק קירור' 'המחשב חם ואף מאוורר לא מסתובב.' 'לבדוק את המאווררים בדחיפות'
            }
        }
    } else {
        $c.Note = 'חיישני מאווררים וטמפרטורות לא זמינים. LibreHardwareMonitor לא רץ או שלא הופעל בו ספק WMI.'
        Add-Finding 'info' 'קירור' 'מהירות מאווררים וטמפרטורות לא זמינות ללא LibreHardwareMonitor (אופציונלי)' 'מהירות המאווררים לא נבדקה בסבב הזה.' ''
    }

    return $c
}

# ============================================================
#  איסוף: רשת
# ============================================================

function Collect-Network {
    $n = @{}
    $n.Adapters = @()
    $n.IpConfigs = @()
    $n.Wifi     = $null
    $n.Checks   = @()
    $n.TotalRx  = 0
    $n.TotalTx  = 0

    $adapters = Try-Collect { Get-NetAdapter -ErrorAction Stop } 'Get-NetAdapter'
    if ($adapters) {
        foreach ($a in $adapters) {
            $n.Adapters += [pscustomobject]@{
                Name        = [string]$a.Name
                Description = [string]$a.InterfaceDescription
                Status      = [string]$a.Status
                LinkSpeed   = [string]$a.LinkSpeed
                Mac         = [string]$a.MacAddress
                Index       = $a.ifIndex
                MediaType   = [string]$a.MediaType
                DriverVer   = [string]$a.DriverVersion
                DriverDate  = $a.DriverDate
            }
        }
    }

    $ips = Try-Collect { Get-NetIPConfiguration -ErrorAction Stop } 'Get-NetIPConfiguration'
    if ($ips) {
        foreach ($i in $ips) {
            $v4 = @()
            foreach ($a in @($i.IPv4Address)) { if ($a.IPAddress) { $v4 += [string]$a.IPAddress } }
            $gw = @()
            foreach ($g in @($i.IPv4DefaultGateway)) { if ($g.NextHop) { $gw += [string]$g.NextHop } }
            $dns = @()
            foreach ($d in @($i.DNSServer)) {
                foreach ($adr in @($d.ServerAddresses)) { if ($adr) { $dns += [string]$adr } }
            }
            $n.IpConfigs += [pscustomobject]@{
                Alias    = [string]$i.InterfaceAlias
                Index    = $i.InterfaceIndex
                IPv4     = ($v4 -join ', ')
                Gateway  = ($gw -join ', ')
                Dns      = ($dns -join ', ')
                IPv6     = (@($i.IPv6Address | ForEach-Object { $_.IPAddress }) -join ', ')
            }
        }
    }

    $stats = Try-Collect { Get-NetAdapterStatistics -ErrorAction Stop } 'Get-NetAdapterStatistics'
    if ($stats) {
        foreach ($st in $stats) {
            $n.TotalRx = $n.TotalRx + [double]$st.ReceivedBytes
            $n.TotalTx = $n.TotalTx + [double]$st.SentBytes
        }
    }

    # Wi-Fi: פלט netsh, חילוץ לפי מפתחות יציבים ומספר האחוז
    $wlan = Try-Collect { & netsh wlan show interfaces } 'netsh wlan'
    if ($wlan) {
        $text = ($wlan -join "`n")
        if ($text -match 'SSID\s*:\s*(.+)') {
            $ssid = $Matches[1].Trim()
            $signal = $null
            if ($text -match '(\d{1,3})\s*%') { $signal = [int]$Matches[1] }
            $radio = ''
            if ($text -match 'Radio type\s*:\s*(.+)') { $radio = $Matches[1].Trim() }
            $auth = ''
            if ($text -match 'Authentication\s*:\s*(.+)') { $auth = $Matches[1].Trim() }
            $rxRate = ''
            if ($text -match 'Receive rate \(Mbps\)\s*:\s*(.+)') { $rxRate = $Matches[1].Trim() }
            $txRate = ''
            if ($text -match 'Transmit rate \(Mbps\)\s*:\s*(.+)') { $txRate = $Matches[1].Trim() }
            $n.Wifi = [pscustomobject]@{
                Ssid     = $ssid
                Signal   = $signal
                Radio    = $radio
                Auth     = $auth
                RxRate   = $rxRate
                TxRate   = $txRate
            }
            if ($signal -ne $null -and $signal -lt 40) {
                Add-Finding 'amber' 'רשת' ('קליטת Wi-Fi חלשה: {0}% ({1})' -f $signal, $ssid) ('קליטת ה-Wi-Fi חלשה ({0}%).' -f $signal) 'להתקרב לראוטר או לבדוק את הראוטר'
            }
        }
    }

    # בדיקות תקלות
    $gateway = ''
    foreach ($cfg in $n.IpConfigs) {
        if ($cfg.Gateway -and $cfg.Gateway -ne '') { $gateway = ($cfg.Gateway -split ',')[0].Trim(); break }
    }

    if ($gateway) {
        $ok = $false
        try { $ok = [bool](Test-Connection -ComputerName $gateway -Count 1 -Quiet -ErrorAction Stop) } catch { $ok = $false }
        $n.Checks += [pscustomobject]@{
            Name   = 'שער ברירת מחדל'
            Target = $gateway
            Ok     = $ok
            Detail = 'ping'
        }
        if (-not $ok) { Add-Finding 'red' 'רשת' ('אין תגובה מהראוטר/שער ({0})' -f $gateway) 'המחשב לא מצליח לדבר עם הראוטר.' 'לבדוק כבל או חיבור Wi-Fi ולהפעיל מחדש את הראוטר' }
    } else {
        $n.Checks += [pscustomobject]@{ Name = 'שער ברירת מחדל'; Target = '-'; Ok = $false; Detail = 'לא הוגדר שער' }
    }

    $dnsOk = $false
    $dnsMs = -1
    try {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $res = [System.Net.Dns]::GetHostAddresses('www.microsoft.com')
        $sw.Stop()
        $dnsMs = [int]$sw.ElapsedMilliseconds
        if ($res -and $res.Count -gt 0) { $dnsOk = $true }
    } catch { $dnsOk = $false }
    $n.Checks += [pscustomobject]@{
        Name   = 'פתרון שמות (DNS)'
        Target = 'www.microsoft.com'
        Ok     = $dnsOk
        Detail = ('{0} מ"ש' -f $dnsMs)
    }
    if (-not $dnsOk) { Add-Finding 'red' 'רשת' 'פתרון שמות DNS נכשל - אין גלישה גם אם יש חיבור' 'המחשב לא מצליח לתרגם שמות אתרים לכתובות, ולכן אין גלישה.' 'לבדוק את הגדרות ה-DNS או להפעיל מחדש את הראוטר' }

    $tcp = Test-TcpPort -TargetHost '1.1.1.1' -Port 443 -TimeoutMs 2000
    $n.Checks += [pscustomobject]@{
        Name   = 'יציאה לאינטרנט'
        Target = '1.1.1.1:443'
        Ok     = $tcp.Ok
        Detail = ('{0} מ"ש' -f $tcp.Ms)
    }
    if (-not $tcp.Ok) { Add-Finding 'red' 'רשת' 'אין יציאה לאינטרנט (TCP 443 ל-1.1.1.1 נכשל)' 'אין יציאה לאינטרנט מהמחשב.' 'לבדוק את חיבור האינטרנט של הראוטר' }

    return $n
}

# ============================================================
#  איסוף: שימוש יישומים
# ============================================================

function Collect-Apps {
    $a = @{}
    $a.Cpu        = @()
    $a.Mem        = @()
    $a.Disk       = @()
    $a.Net        = @()
    $a.TotalTcp   = 0
    $a.Established = 0
    $a.Listening  = 0

    $logical = 1
    $cs = Try-Collect { Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop } 'Win32_ComputerSystem'
    if ($cs -and $cs.NumberOfLogicalProcessors) { $logical = [int]$cs.NumberOfLogicalProcessors }

    $procs = @{}
    $plist = Try-Collect { Get-Process -ErrorAction Stop } 'Get-Process'
    if ($plist) {
        foreach ($p in $plist) { $procs[[int]$p.Id] = $p }
    }

    $perf = Try-Collect { Get-CimInstance -ClassName Win32_PerfFormattedData_PerfProc_Process -ErrorAction Stop } 'PerfProc'
    if ($perf) {
        $rows = @()
        foreach ($p in $perf) {
            $name = [string]$p.Name
            if ($name -eq '_Total' -or $name -eq 'Idle') { continue }
            $procId = 0
            try { $procId = [int]$p.IDProcess } catch { $procId = 0 }
            $cpu = 0
            try { $cpu = [double]$p.PercentProcessorTime / $logical } catch { $cpu = 0 }
            $io = 0
            try { $io = ([double]$p.IOReadBytesPersec + [double]$p.IOWriteBytesPersec) / 1MB } catch { $io = 0 }
            $mem = 0
            if ($procs.ContainsKey($procId)) {
                try { $mem = [double]$procs[$procId].WorkingSet64 / 1MB } catch { $mem = 0 }
            }
            $rows += [pscustomobject]@{
                Name   = $name
                Pid    = $procId
                Cpu    = [math]::Round($cpu, 1)
                MemMB  = [math]::Round($mem, 0)
                DiskMBs = [math]::Round($io, 2)
            }
        }
        $a.Cpu  = @($rows | Sort-Object -Property Cpu -Descending | Select-Object -First 12)
        $a.Mem  = @($rows | Sort-Object -Property MemMB -Descending | Select-Object -First 12)
        $a.Disk = @($rows | Sort-Object -Property DiskMBs -Descending | Select-Object -First 10)
    }

    $tcp = Try-Collect { Get-NetTCPConnection -ErrorAction Stop } 'Get-NetTCPConnection'
    if ($tcp) {
        $all = @($tcp)
        $a.TotalTcp = $all.Count
        $a.Established = @($all | Where-Object { $_.State -eq 'Established' }).Count
        $a.Listening   = @($all | Where-Object { $_.State -eq 'Listen' }).Count

        $netRows = @()
        $groups = $all | Group-Object -Property OwningProcess
        foreach ($g in $groups) {
            $procId = 0
            try { $procId = [int]$g.Name } catch { $procId = 0 }
            $pname = 'PID ' + [string]$procId
            if ($procs.ContainsKey($procId)) { $pname = [string]$procs[$procId].ProcessName }
            $est = @($g.Group | Where-Object { $_.State -eq 'Established' })
            $remote = @()
            foreach ($e in $est) {
                if ($e.RemoteAddress -and $e.RemoteAddress -ne '0.0.0.0' -and $e.RemoteAddress -ne '::') {
                    if ($remote -notcontains [string]$e.RemoteAddress) { $remote += [string]$e.RemoteAddress }
                }
            }
            $remoteText = ($remote -join ', ')
            if ($remoteText.Length -gt 90) { $remoteText = $remoteText.Substring(0, 90) + '...' }
            $netRows += [pscustomobject]@{
                Name        = $pname
                Pid         = $procId
                Total       = @($g.Group).Count
                Established = $est.Count
                RemoteCount = $remote.Count
                Remote      = $remoteText
            }
        }
        $a.Net = @($netRows | Sort-Object -Property Total -Descending | Select-Object -First 15)
    }

    return $a
}

# ============================================================
#  איסוף: תחזוקה - תוכניות אתחול, שירותים, עדכונים, אנטי-וירוס
# ============================================================

function Get-StartupExePath {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return '' }
    $c = $Command.Trim()
    $path = ''
    if ($c.StartsWith('"')) {
        $idx = $c.IndexOf('"', 1)
        if ($idx -gt 1) { $path = $c.Substring(1, $idx - 1) }
    } else {
        $parts = $c -split ' '
        if ($parts.Count -gt 0) { $path = $parts[0] }
    }
    if (-not $path) { return '' }
    try { $path = [Environment]::ExpandEnvironmentVariables($path) } catch { }
    return $path
}

function Collect-Maintenance {
    $m = @{}
    $m.Startup     = @()
    $m.Services    = @()
    $m.BadServices = @()
    $m.Updates     = $null
    $m.Defender    = $null

    # תוכניות אתחול מהרישום
    $runKeys = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Scope = 'כל המשתמשים' },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Scope = 'כל המשתמשים (32 סיביות)' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Scope = 'המשתמש הנוכחי' }
    )
    foreach ($k in $runKeys) {
        $props = Try-Collect { (Get-ItemProperty -LiteralPath $k.Path -ErrorAction Stop) } ('Run: ' + $k.Path)
        if (-not $props) { continue }
        foreach ($pr in $props.PSObject.Properties) {
            if ($pr.Name.StartsWith('PS')) { continue }
            $cmd = [string]$pr.Value
            $exe = Get-StartupExePath $cmd
            $missing = $false
            if ($exe -and $exe.IndexOf('\') -ge 0 -and -not (Test-Path -LiteralPath $exe)) { $missing = $true }
            $suspicious = $false
            if ($cmd -match '%TEMP%' -or $cmd -match '\\Temp\\' -or $cmd -match 'powershell.*-enc') { $suspicious = $true }
            $m.Startup += [pscustomobject]@{
                Name       = [string]$pr.Name
                Command    = $cmd
                Source     = ('רישום, ' + $k.Scope)
                Missing    = $missing
                Suspicious = $suspicious
            }
        }
    }

    # תוכניות אתחול מתיקיות
    $startFolders = @(
        @{ Path = [Environment]::GetFolderPath('Startup'); Scope = 'המשתמש הנוכחי' },
        @{ Path = [Environment]::GetFolderPath('CommonStartup'); Scope = 'כל המשתמשים' }
    )
    foreach ($f in $startFolders) {
        if ([string]::IsNullOrWhiteSpace($f.Path)) { continue }
        $files = Try-Collect { Get-ChildItem -LiteralPath $f.Path -File -ErrorAction Stop } ('Startup: ' + $f.Path)
        foreach ($file in @($files)) {
            if ($null -eq $file) { continue }
            if ($file.Name -eq 'desktop.ini') { continue }
            $m.Startup += [pscustomobject]@{
                Name       = [string]$file.Name
                Command    = [string]$file.FullName
                Source     = ('תיקיית הפעלה, ' + $f.Scope)
                Missing    = $false
                Suspicious = $false
            }
        }
    }

    foreach ($st in $m.Startup) {
        if ($st.Missing) {
            Add-Finding 'amber' 'אתחול' ('פריט אתחול שבור: ' + $st.Name) 'תוכנית שאמורה לעלות עם Windows כבר לא קיימת במחשב. היא לא עושה כלום, אבל מוסיפה שגיאה ומאיטה את האתחול.' 'להסיר את הפריט מהאתחול'
        } elseif ($st.Suspicious) {
            Add-Finding 'amber' 'אתחול' ('פריט אתחול לא שגרתי: ' + $st.Name) 'פריט שעולה עם Windows מתיקייה זמנית או בהפעלה מוסתרת. לרוב זו תוכנה שהותקנה בצורה לא מסודרת, ולפעמים משהו לא רצוי.' 'לבדוק את הפריט מול הלקוח ולהסיר אם אינו מזוהה'
        }
    }
    if ($m.Startup.Count -gt 14) {
        Add-Finding 'info' 'אתחול' ('{0} פריטי אתחול' -f $m.Startup.Count) 'הרבה תוכניות עולות עם Windows, וזה מה שמאריך את זמן האתחול.' 'לבחור מה באמת צריך לעלות עם Windows'
    }

    # שירותים
    $svc = Try-Collect { Get-CimInstance -ClassName Win32_Service -ErrorAction Stop } 'Win32_Service'
    if ($svc) {
        $sysRoot = [string]$env:SystemRoot
        foreach ($x in $svc) {
            $path = [string]$x.PathName
            $isWindowsPath = $false
            if ($path -and $sysRoot -and $path.IndexOf($sysRoot, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $isWindowsPath = $true }
            $oddPath = $false
            if ($path -match '\\Temp\\' -or $path -match '%TEMP%' -or $path -match '\\AppData\\Roaming\\') { $oddPath = $true }
            if ($x.StartMode -eq 'Auto' -and $x.State -ne 'Running') {
                $m.BadServices += [pscustomobject]@{
                    Name = [string]$x.Name; Display = [string]$x.DisplayName
                    State = [string]$x.State; StartMode = [string]$x.StartMode
                    Path = $path; Reason = 'auto-stopped'
                }
            } elseif ($oddPath) {
                $m.BadServices += [pscustomobject]@{
                    Name = [string]$x.Name; Display = [string]$x.DisplayName
                    State = [string]$x.State; StartMode = [string]$x.StartMode
                    Path = $path; Reason = 'odd-path'
                }
            } elseif (-not $isWindowsPath -and $x.State -eq 'Running') {
                $m.Services += [pscustomobject]@{
                    Name = [string]$x.Name; Display = [string]$x.DisplayName
                    State = [string]$x.State; StartMode = [string]$x.StartMode
                    Path = $path; Reason = 'third-party'
                }
            }
        }
    }
    $stoppedAuto = @($m.BadServices | Where-Object { $_.Reason -eq 'auto-stopped' })
    if ($stoppedAuto.Count -gt 0) {
        $names = @()
        foreach ($b in ($stoppedAuto | Select-Object -First 3)) { $names += $b.Name }
        Add-Finding 'amber' 'שירותים' ('{0} שירותים מוגדרים לעלות לבד ולא רצים: {1}' -f $stoppedAuto.Count, ($names -join ', ')) 'שירותים שאמורים לעלות עם Windows לא עלו. חלקם לא קריטיים, אבל זה סימן שמשהו לא תקין או שתוכנה הוסרה ולא נוקתה.' 'לבדוק את השירותים האלה'
    }
    foreach ($b in @($m.BadServices | Where-Object { $_.Reason -eq 'odd-path' })) {
        Add-Finding 'red' 'שירותים' ('שירות מתיקייה לא שגרתית: ' + $b.Name) 'שירות שרץ מתיקייה זמנית או מתיקיית משתמש הוא דפוס נפוץ של תוכנה לא רצויה.' 'לבדוק את השירות מול הלקוח לפני שממשיכים'
    }

    # עדכוני Windows
    $qfe = Try-Collect { Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop } 'QFE'
    $lastId = ''
    $lastDate = $null
    if ($qfe) {
        $withDate = @($qfe | Where-Object { $_.InstalledOn })
        if ($withDate.Count -gt 0) {
            $sorted = @($withDate | Sort-Object -Property InstalledOn -Descending)
            $lastId = [string]$sorted[0].HotFixID
            $lastDate = $sorted[0].InstalledOn
        }
    }
    $pending = $false
    $pendingKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress'
    )
    foreach ($pk in $pendingKeys) { if (Test-Path -LiteralPath $pk) { $pending = $true } }
    $wuSvc = Try-Collect { Get-Service -Name wuauserv -ErrorAction Stop } 'wuauserv'
    $wuStatus = ''
    if ($wuSvc) { $wuStatus = [string]$wuSvc.Status }
    $days = $null
    if ($lastDate) {
        try { $days = [int]((Get-Date) - [datetime]$lastDate).TotalDays } catch { $days = $null }
    }
    $m.Updates = [pscustomobject]@{
        LastHotFix    = $lastId
        LastInstalled = $lastDate
        DaysSince     = $days
        PendingReboot = $pending
        WuService     = $wuStatus
    }
    if ($pending) {
        Add-Finding 'amber' 'עדכונים' 'ממתין אתחול להשלמת התקנת עדכונים' 'עדכוני Windows הותקנו אבל המחשב לא אותחל מאז, ולכן הם לא הושלמו.' 'לאתחל את המחשב כדי להשלים את העדכונים'
    }
    if ($days -ne $null -and $days -gt 45) {
        Add-Finding 'amber' 'עדכונים' ('העדכון האחרון הותקן לפני {0} ימים' -f $days) 'המחשב לא קיבל עדכוני מערכת כבר חודש וחצי ויותר. זה פער אבטחה.' 'להריץ Windows Update עד סוף'
    }
    if ($wuStatus -and $wuStatus -ne 'Running') {
        Add-Finding 'amber' 'עדכונים' ('שירות העדכונים במצב ' + $wuStatus) 'שירות העדכונים של Windows לא פעיל, ולכן המחשב לא מקבל עדכונים.' 'להפעיל את שירות העדכונים'
    }

    # אנטי-וירוס
    $mp = Try-Collect { Get-MpComputerStatus -ErrorAction Stop } 'Defender'
    if ($mp) {
        $m.Defender = [pscustomobject]@{
            RealTime     = [bool]$mp.RealTimeProtectionEnabled
            Antivirus    = [bool]$mp.AntivirusEnabled
            SignatureAge = $mp.AntivirusSignatureAge
            LastScan     = $mp.QuickScanEndTime
        }
        if (-not $mp.RealTimeProtectionEnabled) {
            Add-Finding 'red' 'אבטחה' 'הגנת זמן אמת של Windows Defender כבויה' 'הגנת האנטי-וירוס של Windows כבויה, והמחשב חשוף לקבצים מזיקים.' 'להפעיל את Windows Defender או לוודא שיש אנטי-וירוס אחר'
        }
        if ($mp.AntivirusSignatureAge -ne $null -and [int]$mp.AntivirusSignatureAge -gt 7) {
            Add-Finding 'amber' 'אבטחה' ('חתימות האנטי-וירוס בנות {0} ימים' -f [int]$mp.AntivirusSignatureAge) 'האנטי-וירוס לא קיבל חתימות חדשות יותר משבוע, ולכן פחות יעיל.' 'לעדכן את Windows Defender'
        }
    } else {
        Add-Finding 'info' 'אבטחה' 'מצב האנטי-וירוס של Windows לא זמין לקריאה' 'לא הצלחתי לקרוא את מצב ההגנה. יכול להיות שמותקן אנטי-וירוס אחר, או שאין הרשאה.' ''
    }

    return $m
}

function Collect-All {
    $script:Findings.Clear()
    $script:Errors.Clear()
    $script:Data = @{}

    $script:Data.System   = Collect-System
    $script:Data.Storage  = Collect-Storage
    $script:Data.Hardware = Collect-Hardware
    $script:Data.Cooling  = Collect-Cooling
    $script:Data.Network  = Collect-Network
    $script:Data.Apps     = Collect-Apps
    $script:Data.Maintenance = Collect-Maintenance
    $script:Data.Stamp    = Get-Date
    $script:Data.Customer = $script:Customer
    $script:Data.Technician = $script:Technician
    $script:Data.JobId    = $script:JobId

    $script:Collected = @{ System = $true; Storage = $true; Hardware = $true; Cooling = $true; Network = $true; Apps = $true; Maintenance = $true }
}

# ============================================================
#  מדדים חיים (לממשק)
# ============================================================

$script:LiveState = @{ Rx = $null; Tx = $null; At = $null }

function Get-LiveSnapshot {
    $snap = @{}
    $snap.CpuPct  = $null
    $snap.RamPct  = $null
    $snap.DiskPct = $null
    $snap.DiskRead  = $null
    $snap.DiskWrite = $null
    $snap.NetRx   = $null
    $snap.NetTx   = $null

    $cpu = Try-Collect { Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop } 'PerfOS'
    if ($cpu) { $snap.CpuPct = [int]$cpu.PercentProcessorTime }

    $os = Try-Collect { Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } 'OS'
    if ($os) {
        $total = [double]$os.TotalVisibleMemorySize
        $free  = [double]$os.FreePhysicalMemory
        if ($total -gt 0) { $snap.RamPct = [math]::Round(100 - (($free / $total) * 100), 0) }
    }

    $disk = Try-Collect { Get-CimInstance -ClassName Win32_PerfFormattedData_PerfDisk_LogicalDisk -Filter "Name='_Total'" -ErrorAction Stop } 'PerfDisk'
    if ($disk) {
        $snap.DiskPct = [int]$disk.PercentDiskTime
        $snap.DiskRead  = [math]::Round(([double]$disk.DiskReadBytesPersec / 1MB), 1)
        $snap.DiskWrite = [math]::Round(([double]$disk.DiskWriteBytesPersec / 1MB), 1)
    }

    $stats = Try-Collect { Get-NetAdapterStatistics -ErrorAction Stop } 'NetStats'
    if ($stats) {
        $rx = 0
        $tx = 0
        foreach ($st in $stats) {
            $rx = $rx + [double]$st.ReceivedBytes
            $tx = $tx + [double]$st.SentBytes
        }
        $now = Get-Date
        if ($null -ne $script:LiveState.Rx -and $null -ne $script:LiveState.At) {
            $secs = ($now - $script:LiveState.At).TotalSeconds
            if ($secs -gt 0.2) {
                $snap.NetRx = [math]::Round((($rx - $script:LiveState.Rx) / $secs) / 1KB, 0)
                $snap.NetTx = [math]::Round((($tx - $script:LiveState.Tx) / $secs) / 1KB, 0)
            }
        }
        $script:LiveState.Rx = $rx
        $script:LiveState.Tx = $tx
        $script:LiveState.At = $now
    }

    return [pscustomobject]$snap
}

# ============================================================
#  דוח HTML
# ============================================================

function Html-Table {
    param(
        [string[]]$Headers,
        [object[]]$Rows,
        [string]$Note = ''
    )
    $out = New-Object System.Collections.ArrayList
    $null = $out.Add('<div class="tw"><table>')
    $null = $out.Add('<thead><tr>')
    foreach ($h in $Headers) { $null = $out.Add('<th>' + (Esc $h) + '</th>') }
    $null = $out.Add('</tr></thead><tbody>')
    $rowCount = 0
    if ($Rows) { $rowCount = @($Rows).Count }
    if ($rowCount -eq 0) {
        $null = $out.Add('<tr><td class="empty" colspan="' + [string]$Headers.Count + '">אין נתונים להצגה</td></tr>')
    } else {
        foreach ($row in $Rows) {
            $null = $out.Add('<tr>')
            foreach ($cell in $row) {
                $v = ''
                if ($null -ne $cell) { $v = [string]$cell }
                $null = $out.Add('<td>' + $v + '</td>')
            }
            $null = $out.Add('</tr>')
        }
    }
    $null = $out.Add('</tbody></table></div>')
    if ($Note) { $null = $out.Add('<p class="note">' + (Esc $Note) + '</p>') }
    return ($out -join "`n")
}

function Chip {
    param([string]$Level, [string]$Text)
    return ('<span class="chip {0}">{1}</span>' -f $Level, (Esc $Text))
}

function Bar {
    param($Pct)
    $p = 0
    try { $p = [double]$Pct } catch { $p = 0 }
    if ($p -lt 0) { $p = 0 }
    if ($p -gt 100) { $p = 100 }
    $cls = 'bar'
    if ($p -ge 92) { $cls = 'bar red' }
    elseif ($p -ge 85) { $cls = 'bar amber' }
    return ('<div class="{0}"><i style="width:{1}%"></i></div>' -f $cls, [math]::Round($p, 1))
}

function Html-Kpi {
    param([string]$Caption, [string]$Value, [string]$Sub = '')
    $s = ''
    if ($Sub) { $s = '<div class="kpi-sub">' + $Sub + '</div>' }
    return ('<div class="kpi"><div class="kpi-cap">{0}</div><div class="kpi-val">{1}</div>{2}</div>' -f (Esc $Caption), (Esc $Value), $s)
}

function Build-ReportHtml {
    $d   = $script:Data
    $d.Customer   = $script:Customer
    $d.Technician = $script:Technician
    $d.JobId      = $script:JobId
    $sys = $d.System
    $sto = $d.Storage
    $hw  = $d.Hardware
    $coo = $d.Cooling
    $net = $d.Network
    $app = $d.Apps
    $mnt = $d.Maintenance

    $findings = @(Get-SortedFindings)
    $reds   = @($findings | Where-Object { $_.Level -eq 'red' })
    $ambers = @($findings | Where-Object { $_.Level -eq 'amber' })

    $verdictLevel = 'green'
    $verdictText  = 'המחשב תקין'
    $verdictLine  = 'לא נמצאו בעיות שדורשות טיפול.'
    if ($reds.Count -gt 0) {
        $verdictLevel = 'red'
        $verdictText  = 'נדרשת התערבות'
        $verdictLine  = ('נמצאו {0} ממצאים דחופים ו-{1} לבדיקה.' -f $reds.Count, $ambers.Count)
    } elseif ($ambers.Count -gt 0) {
        $verdictLevel = 'amber'
        $verdictText  = 'דרוש טיפול'
        $verdictLine  = ('נמצאו {0} דברים שכדאי לטפל בהם. אין תקלה דחופה.' -f $ambers.Count)
    }

    $p = New-Object System.Collections.ArrayList

    $css = @'
:root {
  --bg: #f5f6f8;
  --card: #ffffff;
  --ink: #131a24;
  --muted: #5f6b7d;
  --dim: #8a94a6;
  --line: #e4e7ec;
  --line2: #d3d8e0;
  --red: #b42318;
  --red-soft: #fee4e2;
  --amber: #b54708;
  --amber-soft: #fef0c7;
  --green: #067647;
  --green-soft: #d1fadf;
  --blue: #175cd3;
  --blue-soft: #e8f0fd;
  --r: 16px;
  --r-sm: 11px;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0; background: var(--bg); color: var(--ink);
  font-family: "Segoe UI Variable Text", "Segoe UI", system-ui, Arial, sans-serif;
  font-size: 15px; line-height: 1.62; direction: rtl;
  -webkit-font-smoothing: antialiased;
}
.wrap { max-width: 1080px; margin: 0 auto; padding: 26px 18px 64px; }

/* ---------- cover ---------- */
header.cover {
  position: relative; overflow: hidden;
  background: linear-gradient(140deg, #0d2438 0%, #17456b 55%, #1c6390 100%);
  color: #fff; border-radius: 20px; padding: 26px 30px 24px; margin-bottom: 16px;
  box-shadow: 0 18px 40px -30px rgba(13, 36, 56, .9);
}
header.cover::after {
  content: ""; position: absolute; inset-inline-end: -80px; top: -110px;
  width: 320px; height: 320px; border-radius: 50%;
  background: radial-gradient(circle, rgba(56, 189, 248, .30), transparent 65%);
}
.cover-top { display: flex; align-items: center; gap: 12px; margin-bottom: 14px; position: relative; }
.cover-mark {
  width: 40px; height: 40px; border-radius: 12px; flex: 0 0 auto; display: grid; place-items: center;
  background: linear-gradient(140deg, #2563eb, #0ea5e9 60%, #22d3ee);
  box-shadow: 0 8px 20px -10px rgba(37, 99, 235, .95), 0 0 0 1px rgba(255, 255, 255, .16) inset;
}
.cover-brand { font-size: 14px; font-weight: 600; letter-spacing: .02em; }
.cover-brand span { display: block; font-weight: 400; font-size: 12px; color: #b6d3ea; }
header.cover h1 { margin: 0 0 12px; font-size: 29px; line-height: 1.25; letter-spacing: -.01em; position: relative; }
.cover-grid { display: flex; flex-wrap: wrap; gap: 9px 26px; font-size: 14px; color: #cfe2f3; position: relative; }
.cover-grid span { display: inline-flex; align-items: baseline; gap: 6px; }
.cover-grid b { color: #fff; font-weight: 600; }

/* ---------- verdict ---------- */
.verdict {
  border-radius: var(--r); padding: 18px 22px; margin-bottom: 16px;
  border: 1px solid var(--line); background: var(--card);
  display: flex; align-items: center; gap: 16px; flex-wrap: wrap;
  border-inline-start: 5px solid var(--line2);
  box-shadow: 0 1px 2px rgba(16, 24, 40, .05);
}
.verdict.red { border-inline-start-color: var(--red); background: linear-gradient(90deg, var(--red-soft), #fff 42%); }
.verdict.amber { border-inline-start-color: var(--amber); background: linear-gradient(90deg, var(--amber-soft), #fff 42%); }
.verdict.green { border-inline-start-color: var(--green); background: linear-gradient(90deg, var(--green-soft), #fff 42%); }
.verdict .big {
  font-size: 23px; font-weight: 700; padding: 6px 18px; border-radius: 999px; white-space: nowrap;
  letter-spacing: -.01em;
}
.verdict.red .big { background: #fff; color: var(--red); box-shadow: 0 0 0 1px rgba(180, 35, 24, .18) inset; }
.verdict.amber .big { background: #fff; color: var(--amber); box-shadow: 0 0 0 1px rgba(181, 71, 8, .18) inset; }
.verdict.green .big { background: #fff; color: var(--green); box-shadow: 0 0 0 1px rgba(6, 118, 71, .18) inset; }
.verdict .why { color: var(--muted); font-size: 14.5px; }

/* ---------- sections ---------- */
section {
  background: var(--card); border: 1px solid var(--line); border-radius: var(--r);
  padding: 20px 22px 22px; margin-bottom: 14px;
  box-shadow: 0 1px 2px rgba(16, 24, 40, .05);
}
section > h2 { margin: 0 0 4px; font-size: 19px; letter-spacing: -.01em; display: flex; align-items: center; }
section > h2 .num {
  background: var(--blue-soft); color: var(--blue); border-radius: 9px; font-size: 12.5px;
  padding: 2px 10px; font-weight: 700; margin-inline-end: 9px;
  font-variant-numeric: tabular-nums;
}
.sub { color: var(--muted); font-size: 13.5px; margin: 0 0 14px; }

/* ---------- chips ---------- */
.chips { display: flex; flex-wrap: wrap; gap: 8px; margin: 8px 0 2px; }
.chip {
  display: inline-block; border-radius: 999px; padding: 4px 12px; font-size: 12.8px; font-weight: 600;
  background: #f1f3f6; color: #475467; border: 1px solid transparent;
  white-space: nowrap;
}
.chip.red { background: var(--red-soft); color: var(--red); border-color: rgba(180, 35, 24, .22); }
.chip.amber { background: var(--amber-soft); color: var(--amber); border-color: rgba(181, 71, 8, .22); }
.chip.green { background: var(--green-soft); color: var(--green); border-color: rgba(6, 118, 71, .2); }
.chip.info { background: var(--blue-soft); color: var(--blue); border-color: rgba(23, 92, 211, .2); }

/* ---------- findings list ---------- */
ul.found { margin: 8px 0 0; padding: 0; list-style: none; }
ul.found li {
  padding: 11px 0; border-bottom: 1px solid var(--line);
  display: flex; gap: 11px; align-items: flex-start; font-size: 14.5px;
}
ul.found li:last-child { border-bottom: 0; padding-bottom: 2px; }
.dot { width: 10px; height: 10px; border-radius: 50%; margin-top: 8px; flex: 0 0 10px; }
.dot.red { background: var(--red); box-shadow: 0 0 0 3px rgba(180, 35, 24, .14); }
.dot.amber { background: var(--amber); box-shadow: 0 0 0 3px rgba(181, 71, 8, .14); }
ol.recs { margin: 8px 0 0; padding-inline-start: 24px; }
ol.recs li { padding: 5px 0; font-size: 14.5px; }
ol.recs li::marker { color: var(--blue); font-weight: 700; }

/* ---------- kpis ---------- */
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-top: 10px; }
.kpi {
  border: 1px solid var(--line); border-radius: var(--r-sm); padding: 12px 14px;
  background: linear-gradient(180deg, #fbfcfd, #fff);
}
.kpi-cap { color: var(--muted); font-size: 12px; letter-spacing: .02em; }
.kpi-val { font-size: 19px; font-weight: 700; margin-top: 3px; letter-spacing: -.01em; font-variant-numeric: tabular-nums; }
.kpi-sub { color: var(--dim); font-size: 11.8px; margin-top: 1px; }

/* ---------- tables ---------- */
.tw { overflow-x: auto; margin: 12px 0 4px; border: 1px solid var(--line); border-radius: var(--r-sm); }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { text-align: right; padding: 10px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
th {
  background: #f7f9fb; color: var(--muted); font-weight: 600; font-size: 12.5px;
  letter-spacing: .02em; white-space: nowrap; border-bottom: 1px solid var(--line2);
}
tbody tr:nth-child(even) { background: #fcfcfd; }
tbody tr:last-child td { border-bottom: 0; }
td { font-variant-numeric: tabular-nums; }
td.empty { color: var(--dim); text-align: center; padding: 18px 12px; }

/* ---------- bars, notes ---------- */
.bar { background: #eef1f5; border-radius: 999px; height: 8px; width: 100%; min-width: 80px; overflow: hidden; }
.bar i { display: block; height: 100%; background: var(--green); border-radius: 999px; }
.bar.amber i { background: var(--amber); }
.bar.red i { background: var(--red); }
.note { color: var(--muted); font-size: 12.8px; margin: 9px 0 0; }
.clean {
  border: 1px solid rgba(6, 118, 71, .28); background: #ecfdf3; border-radius: var(--r-sm);
  padding: 15px 17px; color: #05603a; font-weight: 600;
}
.appendix { page-break-before: always; }
footer {
  color: var(--dim); font-size: 12.5px; text-align: center; margin-top: 22px; line-height: 1.6;
}

/* ---------- print ---------- */
@media print {
  body { background: #fff; font-size: 12px; }
  .wrap { max-width: none; padding: 0; }
  header.cover { box-shadow: none; }
  section, header.cover, .verdict { break-inside: avoid; box-shadow: none; }
  section { border-color: #dfe3e8; }
  .tw { overflow: visible; }
  a { color: inherit; text-decoration: none; }
}
'@

    $null = $p.Add('<!DOCTYPE html>')
    $null = $p.Add('<html lang="he" dir="rtl">')
    $null = $p.Add('<head>')
    $null = $p.Add('<meta charset="utf-8">')
    $null = $p.Add('<meta name="viewport" content="width=device-width, initial-scale=1">')
    $title = 'דוח בדיקת מחשב'
    if ($d.Customer) { $title = $title + ' - ' + $d.Customer }
    $null = $p.Add('<title>' + (Esc $title) + '</title>')
    $null = $p.Add('<style>')
    $null = $p.Add($css)
    $null = $p.Add('</style>')
    $null = $p.Add('</head><body><div class="wrap">')

    # ---------- כריכה
    $machineName = ''
    $machineModel = ''
    $osLine = ''
    if ($sys) {
        $machineName = [string]$sys.ComputerName
        $machineModel = (([string]$sys.Manufacturer + ' ' + [string]$sys.Model).Trim())
        if ($machineModel -and [string]$sys.Model -and ([string]$sys.Model).StartsWith([string]$sys.Manufacturer)) { $machineModel = [string]$sys.Model }
        $osLine = ([string]$sys.OsCaption + ' ' + [string]$sys.DisplayVersion).Trim()
    }
    $stamp = ''
    if ($d.Stamp) { $stamp = ([datetime]$d.Stamp).ToString('dd/MM/yyyy HH:mm') }

    $markSvg = '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 15.5a9 9 0 1 1 17 0"></path><path d="M12 12.8 16 9"></path><circle cx="12" cy="13.6" r="1.6" fill="#ffffff" stroke="none"></circle></svg>'
    $null = $p.Add('<header class="cover">')
    $null = $p.Add('<div class="cover-top"><div class="cover-mark">' + $markSvg + '</div><div class="cover-brand">TechCheck<span>דוח בדיקה למסירה ללקוח</span></div></div>')
    $null = $p.Add('<h1>דוח בדיקת מחשב</h1>')
    $null = $p.Add('<div class="cover-grid">')
    if ($d.Customer) { $null = $p.Add('<span>לקוח: <b>' + (Esc $d.Customer) + '</b></span>') }
    if ($d.JobId) { $null = $p.Add('<span>מס&#39; עבודה: <b>' + (Esc $d.JobId) + '</b></span>') }
    if ($d.Technician) { $null = $p.Add('<span>טכנאי: <b>' + (Esc $d.Technician) + '</b></span>') }
    $null = $p.Add('<span>תאריך: <b>' + (Esc $stamp) + '</b></span>')
    if ($machineName) { $null = $p.Add('<span>מחשב: <b>' + (Esc $machineName) + '</b></span>') }
    if ($machineModel) { $null = $p.Add('<span>דגם: <b>' + (Esc $machineModel) + '</b></span>') }
    if ($osLine) { $null = $p.Add('<span>מערכת: <b>' + (Esc $osLine) + '</b></span>') }
    $null = $p.Add('</div>')
    $null = $p.Add('</header>')

    # ---------- שורה תחתונה
    $null = $p.Add('<div class="verdict ' + $verdictLevel + '">')
    $null = $p.Add('<div class="big">' + (Esc $verdictText) + '</div>')
    $null = $p.Add('<div class="why">' + (Esc $verdictLine) + '</div>')
    $null = $p.Add('</div>')

    # ---------- מצב לפי נושא
    $areas = @(
        @{ Name = 'מערכת'; Key = 'מערכת' },
        @{ Name = 'אחסון'; Key = 'אחסון' },
        @{ Name = 'חומרה'; Key = 'חומרה' },
        @{ Name = 'התקנים'; Key = 'התקנים' },
        @{ Name = 'קירור'; Key = 'קירור' },
        @{ Name = 'רשת'; Key = 'רשת' },
        @{ Name = 'אבטחה'; Key = 'אבטחה' },
        @{ Name = 'עדכונים'; Key = 'עדכונים' },
        @{ Name = 'אתחול'; Key = 'אתחול' },
        @{ Name = 'שירותים'; Key = 'שירותים' }
    )
    $null = $p.Add('<section>')
    $null = $p.Add('<h2><span class="num">1</span> מצב לפי נושא</h2>')
    $null = $p.Add('<p class="sub">כל נושא נבדק בנפרד. ירוק פירושו שלא נמצאה בעיה.</p>')
    $null = $p.Add('<div class="chips">')
    foreach ($a in $areas) {
        $areaFindings = @($findings | Where-Object { $_.Area -eq $a.Key -and ($_.Level -eq 'red' -or $_.Level -eq 'amber') })
        $lvl = 'green'
        $label = 'תקין'
        foreach ($f in $areaFindings) { if ($f.Level -eq 'red') { $lvl = 'red' } elseif ($lvl -ne 'red') { $lvl = 'amber' } }
        if ($lvl -eq 'red') { $label = 'דחוף' }
        elseif ($lvl -eq 'amber') { $label = 'לבדיקה' }
        $null = $p.Add('<span class="chip ' + $lvl + '">' + (Esc $a.Name) + ': ' + (Esc $label) + '</span>')
    }
    $null = $p.Add('</div>')
    $null = $p.Add('</section>')

    # ---------- מה מצאנו
    $null = $p.Add('<section>')
    $null = $p.Add('<h2><span class="num">2</span> מה מצאנו</h2>')
    $issues = @($findings | Where-Object { $_.Level -eq 'red' -or $_.Level -eq 'amber' })
    if ($issues.Count -eq 0) {
        $null = $p.Add('<div class="clean">לא נמצאו בעיות. המחשב נראה תקין.</div>')
    } else {
        $null = $p.Add('<p class="sub">הדברים שדורשים תשומת לב, בשפה פשוטה.</p>')
        $null = $p.Add('<ul class="found">')
        foreach ($f in $issues) {
            $text = $f.Plain
            if ([string]::IsNullOrWhiteSpace($text)) { $text = $f.Text }
            $null = $p.Add('<li><span class="dot ' + $f.Level + '"></span><span>' + (Esc $text) + '</span></li>')
        }
        $null = $p.Add('</ul>')
    }
    $null = $p.Add('</section>')

    # ---------- המלצות
    $null = $p.Add('<section>')
    $null = $p.Add('<h2><span class="num">3</span> המלצות</h2>')
    $fixes = @()
    foreach ($f in $issues) {
        $fx = [string]$f.Fix
        if ([string]::IsNullOrWhiteSpace($fx)) { continue }
        if ($fixes -notcontains $fx) { $fixes += $fx }
    }
    if ($fixes.Count -eq 0) {
        $null = $p.Add('<p class="sub">אין המלצות מיוחדות. אפשר להמשיך להשתמש במחשב כמו שהוא.</p>')
    } else {
        $null = $p.Add('<ol class="recs">')
        foreach ($fx in $fixes) { $null = $p.Add('<li>' + (Esc $fx) + '</li>') }
        $null = $p.Add('</ol>')
    }
    $null = $p.Add('</section>')

    # ---------- מדדים במבט אחד
    $null = $p.Add('<section>')
    $null = $p.Add('<h2><span class="num">4</span> מדדים במבט אחד</h2>')
    $null = $p.Add('<div class="kpis">')

    $freeText = '-'
    if ($sto -and $sto.Volumes) {
        $sysVol = $null
        foreach ($v in $sto.Volumes) { if ($v.Letter -eq 'C:') { $sysVol = $v } }
        if (-not $sysVol) { $sysVol = $sto.Volumes[0] }
        if ($sysVol) {
            $freeText = ((Fmt-Bytes $sysVol.Free) + ' פנוי')
            $null = $p.Add((Html-Kpi ('מקום פנוי ב-' + $sysVol.Letter) $freeText ([string]$sysVol.UsedPct + '% בשימוש')))
        }
    }
    if ($sto) {
        $worstHealth = 'תקין'
        foreach ($dk in $sto.Disks) {
            $h = Get-HealthName $dk.Health
            if ($h -ne 'תקין' -and $h -ne 'לא ידוע') { $worstHealth = $h }
            if ($null -ne $dk.Wear -and $dk.Wear -ge 60) { $worstHealth = ('שחיקה ' + [string]$dk.Wear + '%') }
        }
        $diskCount = @($sto.Disks).Count
        $diskWord = [string]$diskCount + ' כוננים'
        if ($diskCount -eq 1) { $diskWord = 'כונן אחד' }
        elseif ($diskCount -eq 2) { $diskWord = 'שני כוננים' }
        $null = $p.Add((Html-Kpi 'בריאות כוננים' $worstHealth $diskWord))
    }
    if ($hw -and $hw.Battery) {
        $wearText = 'לא זמין'
        if ($null -ne $hw.Battery.WearPct) { $wearText = [string]$hw.Battery.WearPct + '%' }
        $null = $p.Add((Html-Kpi 'בלאי סוללה' $wearText ('טעינה ' + [string]$hw.Battery.ChargePct + '%')))
    } elseif ($hw) {
        $null = $p.Add((Html-Kpi 'סוללה' 'לא נייד' 'מחשב שולחני'))
    }
    if ($sys) {
        $null = $p.Add((Html-Kpi 'זיכרון' (Fmt-Bytes $sys.TotalRam) ([string]$sys.RamUsedPct + '% בשימוש')))
    }
    if ($coo -and $coo.Available) {
        $maxTemp = 0
        foreach ($s in $coo.Sensors) { if ($s.Type -eq 'Temperature' -and $null -ne $s.Value -and [double]$s.Value -gt $maxTemp) { $maxTemp = [double]$s.Value } }
        if ($maxTemp -gt 0) { $null = $p.Add((Html-Kpi 'טמפרטורה מקסימלית' (Ltr ([string][math]::Round($maxTemp, 0) + '°C')) 'חיישן פנימי')) }
    }
    if ($mnt -and $mnt.Updates) {
        $upText = 'לא ידוע'
        $upSub = ''
        if ($mnt.Updates.DaysSince -ne $null) {
            $upText = ('לפני ' + [string]$mnt.Updates.DaysSince + ' ימים')
            $upSub = [string]$mnt.Updates.LastHotFix
        }
        $null = $p.Add((Html-Kpi 'עדכון Windows אחרון' $upText $upSub))
    }
    $null = $p.Add('</div>')
    $null = $p.Add('</section>')

    # ---------- פירוט ממצאים
    $null = $p.Add('<section>')
    $null = $p.Add('<h2><span class="num">5</span> פירוט הממצאים</h2>')
    if ($issues.Count -eq 0) {
        $null = $p.Add('<p class="sub">אין ממצאים להצגה.</p>')
    } else {
        $rows = @()
        foreach ($f in $issues) {
            $label = 'לבדיקה'
            if ($f.Level -eq 'red') { $label = 'דחוף' }
            $plain = [string]$f.Plain
            if ([string]::IsNullOrWhiteSpace($plain)) { $plain = '-' }
            $fix = [string]$f.Fix
            if ([string]::IsNullOrWhiteSpace($fix)) { $fix = '-' }
            $rows += , @(
                (Chip $f.Level $label),
                (Esc $f.Area),
                (Esc $f.Text),
                (Esc $plain),
                (Esc $fix)
            )
        }
        $null = $p.Add((Html-Table -Headers @('דחיפות', 'נושא', 'מה נמצא', 'מה זה אומר', 'המלצה') -Rows $rows))
    }
    $null = $p.Add('</section>')

    # ---------- נספח טכני
    $null = $p.Add('<div class="appendix">')
    $null = $p.Add('<section>')
    $null = $p.Add('<h2>נספח: נתונים טכניים</h2>')
    $null = $p.Add('<p class="sub">הנתונים שמאחורי הסיכום. לטכנאי ולמי שרוצה את הפרטים.</p>')
    $null = $p.Add('</section>')

    if ($sys) {
        $null = $p.Add('<section>')
        $null = $p.Add('<h2><span class="num">6</span> מערכת</h2>')
        $rows = @()
        $rows += , @('שם מחשב', (Esc $sys.ComputerName))
        $rows += , @('משתמש', (Esc (Ltr ($sys.UserDomain + '\' + $sys.UserName))))
        $rows += , @('מערכת הפעלה', (Esc ($sys.OsCaption + ' ' + $sys.DisplayVersion)))
        $rows += , @('גרסה ובנייה', (Esc ('Windows ' + $sys.OsVersion + ' / ' + $sys.OsBuild)))
        $rows += , @('ארכיטקטורה', (Esc $sys.OsArch))
        $modelLine = (([string]$sys.Manufacturer + ' ' + [string]$sys.Model).Trim())
        if ($modelLine -and [string]$sys.Model -and ([string]$sys.Model).StartsWith([string]$sys.Manufacturer)) { $modelLine = [string]$sys.Model }
        $rows += , @('יצרן ודגם', (Esc $modelLine))
        $rows += , @('מעבדים לוגיים', (Esc ([string]$sys.LogicalProcessors)))
        $rows += , @('זיכרון פיזי', (Esc (Fmt-Bytes $sys.TotalRam)))
        $rows += , @('זמן מאתחול', (Esc (Fmt-Uptime $sys.UpTime)))
        $rows += , @('תאריך התקנה', (Esc (Fmt-Date $sys.InstallDate)))
        $rows += , @('אזור זמן', (Esc $sys.TimeZone))
        $rows += , @('הרשאות', (Esc ($(if ($sys.IsAdmin) { 'מנהל' } else { 'משתמש רגיל' }))))
        $null = $p.Add((Html-Table -Headers @('שדה', 'ערך') -Rows $rows))
        $null = $p.Add('</section>')
    }

    if ($sto) {
        $null = $p.Add('<section>')
        $null = $p.Add('<h2><span class="num">7</span> אחסון</h2>')
        $rows = @()
        foreach ($v in $sto.Volumes) {
            $rows += , @(
                (Esc $v.Letter),
                (Esc $v.Label),
                (Esc $v.Fs),
                (Esc (Fmt-Bytes $v.Size)),
                (Esc (Fmt-Bytes $v.Free)),
                ((Esc ([string]$v.UsedPct + '%')) + (Bar $v.UsedPct))
            )
        }
        $null = $p.Add((Html-Table -Headers @('כונן', 'תווית', 'מערכת קבצים', 'נפח', 'פנוי', 'בשימוש') -Rows $rows))
        $diskRows = @()
        foreach ($dk in $sto.Disks) {
            $wearText = '-'
            if ($null -ne $dk.Wear) { $wearText = [string]$dk.Wear + '%' }
            $tempText = '-'
            if ($null -ne $dk.Temp) { $tempText = (Ltr ([string]$dk.Temp + '°C')) }
            $hoursText = '-'
            if ($null -ne $dk.Hours) { $hoursText = (Fmt-Num $dk.Hours 0 'שעות') }
            $diskRows += , @(
                (Esc $dk.Name),
                (Esc $dk.Media),
                (Esc $dk.Bus),
                (Esc (Fmt-Bytes $dk.Size)),
                (Esc (Get-HealthName $dk.Health)),
                (Esc $wearText),
                (Esc $tempText),
                (Esc $hoursText)
            )
        }
        $null = $p.Add((Html-Table -Headers @('דיסק', 'סוג', 'ממשק', 'נפח', 'בריאות', 'שחיקה', 'טמפרטורה', 'שעות עבודה') -Rows $diskRows -Note $sto.Note))
        $null = $p.Add('</section>')
    }

    if ($hw) {
        $null = $p.Add('<section>')
        $null = $p.Add('<h2><span class="num">8</span> חומרה</h2>')
        $rows = @()
        if ($hw.Cpu) {
            $rows += , @('מעבד', (Esc $hw.Cpu.Name))
            $rows += , @('ליבות / תהליכונים', (Esc ([string]$hw.Cpu.Cores + ' / ' + [string]$hw.Cpu.Threads)))
            $rows += , @('מהירות מקסימלית', (Esc (Ltr ([string]$hw.Cpu.MaxClockMHz + ' MHz'))))
        }
        if ($hw.Board) { $rows += , @('לוח אם', (Esc ($hw.Board.Manufacturer + ' ' + $hw.Board.Product))) }
        if ($hw.Bios) {
            $rows += , @('BIOS', (Esc ($hw.Bios.Manufacturer + ' ' + $hw.Bios.Version)))
            $rows += , @('תאריך BIOS', (Esc (Fmt-DateOnly $hw.Bios.ReleaseDate)))
        }
        if ($hw.RamSlotsTotal) { $rows += , @('חריצי זיכרון', (Esc ([string]$hw.RamSlotsUsed + ' בשימוש מתוך ' + [string]$hw.RamSlotsTotal))) }
        if ($hw.Battery) {
            $wearText = 'לא זמין'
            if ($null -ne $hw.Battery.WearPct) { $wearText = [string]$hw.Battery.WearPct + '%' }
            $rows += , @('סוללה', (Esc ('טעינה ' + [string]$hw.Battery.ChargePct + '% | בלאי ' + $wearText)))
        }
        $null = $p.Add((Html-Table -Headers @('שדה', 'ערך') -Rows $rows))

        $rrows = @()
        foreach ($m in $hw.RamModules) {
            $rrows += , @((Esc $m.Slot), (Esc (Ltr ([string]$m.SizeGB + ' GB'))), (Esc $m.Type), (Esc (Ltr ([string]$m.SpeedMHz + ' MHz'))), (Esc $m.Manufacturer), (Esc $m.PartNumber))
        }
        $null = $p.Add((Html-Table -Headers @('חריץ', 'נפח', 'סוג', 'מהירות', 'יצרן', 'מק"ט') -Rows $rrows))

        $grows = @()
        foreach ($g in $hw.Gpus) {
            $grows += , @((Esc $g.Name), (Esc $g.DriverVersion), (Esc (Fmt-DateOnly $g.DriverDate)), (Esc (Fmt-Bytes $g.AdapterRam)), (Esc (Ltr $g.Resolution)))
        }
        $null = $p.Add((Html-Table -Headers @('כרטיס גרפי', 'גרסת דרייבר', 'תאריך דרייבר', 'זיכרון', 'רזולוציה') -Rows $grows))

        $prows = @()
        foreach ($pd in $hw.ProblemDevices) {
            $lvl = 'amber'
            if ($pd.Code -eq 28 -or $pd.Code -eq 43 -or $pd.Code -eq 10) { $lvl = 'red' }
            $prows += , @((Esc $pd.Name), (Esc $pd.Class), (Esc $pd.Meaning), (Chip $lvl ('קוד ' + [string]$pd.Code)))
        }
        $null = $p.Add((Html-Table -Headers @('התקן', 'מחלקה', 'משמעות', 'קוד') -Rows $prows -Note 'התקנים עם קוד שגיאה שונה מאפס. לרוב מדובר בדרייבר חסר.'))
        $null = $p.Add('</section>')
    }

    if ($mnt) {
        $null = $p.Add('<section>')
        $null = $p.Add('<h2><span class="num">9</span> תחזוקה</h2>')
        if ($mnt.Updates) {
            $rows = @()
            $rows += , @('עדכון אחרון', (Esc ([string]$mnt.Updates.LastHotFix + ' (' + (Fmt-Date $mnt.Updates.LastInstalled) + ')')))
            $daysText = '-'
            if ($mnt.Updates.DaysSince -ne $null) { $daysText = [string]$mnt.Updates.DaysSince + ' ימים' }
            $rows += , @('ימים מאז עדכון', (Esc $daysText))
            $rows += , @('ממתין אתחול', (Esc ($(if ($mnt.Updates.PendingReboot) { 'כן' } else { 'לא' }))))
            $rows += , @('שירות עדכונים', (Esc $mnt.Updates.WuService))
            if ($mnt.Defender) {
                $rtText = 'כבוי'
                if ($mnt.Defender.RealTime) { $rtText = 'פעיל' }
                $rows += , @('הגנת זמן אמת', (Esc $rtText))
                $sigText = '-'
                if ($mnt.Defender.SignatureAge -ne $null) { $sigText = [string]$mnt.Defender.SignatureAge + ' ימים' }
                $rows += , @('גיל חתימות אנטי-וירוס', (Esc $sigText))
            }
            $null = $p.Add((Html-Table -Headers @('שדה', 'ערך') -Rows $rows))
        }

        $srows = @()
        foreach ($st in $mnt.Startup) {
            $flag = ''
            if ($st.Missing) { $flag = 'שבור' }
            elseif ($st.Suspicious) { $flag = 'לא שגרתי' }
            $srows += , @((Esc $st.Name), (Esc $st.Source), (Esc $flag), (Esc (Ltr $st.Command)))
        }
        $null = $p.Add((Html-Table -Headers @('פריט אתחול', 'מקור', 'סימון', 'פקודה') -Rows $srows))

        $brows = @()
        foreach ($b in $mnt.BadServices) {
            $reason = 'מוגדר אוטומטי ולא רץ'
            if ($b.Reason -eq 'odd-path') { $reason = 'נתיב לא שגרתי' }
            $brows += , @((Esc $b.Name), (Esc $b.Display), (Esc (Get-ServiceStateName $b.State)), (Esc $reason), (Esc (Ltr $b.Path)))
        }
        $null = $p.Add((Html-Table -Headers @('שירות', 'תיאור', 'מצב', 'סיבה', 'נתיב') -Rows $brows))
        $null = $p.Add('</section>')
    }

    if ($coo) {
        $null = $p.Add('<section>')
        $null = $p.Add('<h2><span class="num">10</span> קירור ומאווררים</h2>')
        if ($coo.Available) {
            $null = $p.Add('<p class="sub">' + (Esc ('מקור הנתונים: ' + $coo.Source)) + '</p>')
            $rows = @()
            foreach ($s in $coo.Sensors) {
                $typeName = $s.Type
                if ($typeName -eq 'Temperature') { $typeName = 'טמפרטורה' }
                elseif ($typeName -eq 'Fan') { $typeName = 'מאוורר' }
                elseif ($typeName -eq 'Power') { $typeName = 'הספק' }
                elseif ($typeName -eq 'Load') { $typeName = 'עומס' }
                $unit = ''
                if ($s.Type -eq 'Temperature') { $unit = '°C' }
                elseif ($s.Type -eq 'Fan') { $unit = 'RPM' }
                elseif ($s.Type -eq 'Power') { $unit = 'W' }
                elseif ($s.Type -eq 'Load') { $unit = '%' }
                $rows += , @((Esc $typeName), (Esc $s.Name), (Esc (Fmt-SensorValue $s.Value $unit)))
            }
            $null = $p.Add((Html-Table -Headers @('סוג', 'חיישן', 'ערך') -Rows $rows))
        } else {
            $null = $p.Add('<p class="sub">מהירות מאווררים וטמפרטורות מדויקות דורשות כלי חיישנים חיצוני (LibreHardwareMonitor).</p>')
        }
        $null = $p.Add('</section>')
    }

    if ($net) {
        $null = $p.Add('<section>')
        $null = $p.Add('<h2><span class="num">11</span> רשת</h2>')
        $crows = @()
        foreach ($chk in $net.Checks) {
            $lvl = 'red'
            $txt = 'נכשל'
            if ($chk.Ok) { $lvl = 'green'; $txt = 'תקין' }
            $crows += , @((Esc $chk.Name), (Esc $chk.Target), (Chip $lvl $txt), (Esc $chk.Detail))
        }
        $null = $p.Add((Html-Table -Headers @('בדיקה', 'יעד', 'תוצאה', 'פירוט') -Rows $crows))

        $arows = @()
        foreach ($a in $net.Adapters) {
            $arows += , @((Esc $a.Name), (Esc $a.Description), (Esc $a.Status), (Esc (Ltr $a.LinkSpeed)), (Esc (Ltr $a.Mac)))
        }
        $null = $p.Add((Html-Table -Headers @('מתאם', 'תיאור', 'מצב', 'מהירות', 'MAC') -Rows $arows))

        $irows = @()
        foreach ($ic in $net.IpConfigs) {
            $irows += , @((Esc $ic.Alias), (Esc (Ltr $ic.IPv4)), (Esc (Ltr $ic.Gateway)), (Esc (Ltr $ic.Dns)))
        }
        $null = $p.Add((Html-Table -Headers @('מתאם', 'כתובת IP', 'שער', 'שרתי DNS') -Rows $irows))
        if ($net.Wifi) {
            $null = $p.Add('<p class="note">' + (Esc ('Wi-Fi: ' + $net.Wifi.Ssid + ' | קליטה ' + [string]$net.Wifi.Signal + '% | ' + $net.Wifi.Radio)) + '</p>')
        }
        $null = $p.Add('</section>')
    }

    if ($app) {
        $null = $p.Add('<section>')
        $null = $p.Add('<h2><span class="num">12</span> יישומים</h2>')
        $rows = @()
        foreach ($r in $app.Cpu) {
            $rows += , @((Esc $r.Name), (Esc ([string]$r.Pid)), (Esc ((Fmt-Num $r.Cpu 1) + '%')), (Esc (Ltr ((Fmt-Num $r.MemMB 0) + ' MB'))))
        }
        $null = $p.Add((Html-Table -Headers @('תהליך', 'PID', 'מעבד', 'זיכרון') -Rows $rows -Note ('חיבורי TCP פעילים כרגע: ' + [string]$app.Established)))
        $null = $p.Add('</section>')
    }

    $null = $p.Add('</div>')

    # ---------- מה לא נאסף
    $errs = @($script:Errors)
    if ($errs.Count -gt 0) {
        $null = $p.Add('<section>')
        $null = $p.Add('<h2><span class="num">13</span> מה לא נאסף</h2>')
        $null = $p.Add('<p class="sub">פריטים שלא היו זמינים לקריאה במחשב הזה. הכלי ממשיך בלעדיהם.</p>')
        $rows = @()
        foreach ($e in $errs) { $rows += , @((Esc $e)) }
        $null = $p.Add((Html-Table -Headers @('פריט') -Rows $rows))
        $null = $p.Add('</section>')
    }

    # ---------- כותרת תחתונה
    $tech = [string]$d.Technician
    if ([string]::IsNullOrWhiteSpace($tech)) { $tech = 'לא צוין' }
    $null = $p.Add('<footer>')
    $null = $p.Add((Esc ('נבדק על ידי: ' + $tech + ' | ' + $stamp + ' | TechCheck ' + $script:Version)))
    $null = $p.Add('<br>')
    $null = $p.Add((Esc $script:ReadOnlyNote))
    $null = $p.Add('</footer>')
    $null = $p.Add('</div></body></html>')

    return ($p -join "`n")
}

function Get-SafeFileName {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $bad = [System.IO.Path]::GetInvalidFileNameChars()
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        if ($bad -contains $ch) { [void]$sb.Append('-') } else { [void]$sb.Append($ch) }
    }
    $out = $sb.ToString().Trim()
    if ($out.Length -gt 40) { $out = $out.Substring(0, 40).Trim() }
    return $out
}

function Save-Report {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $script:OutDir)) {
        New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null
    }
    if ([string]::IsNullOrWhiteSpace($Path)) {
        $parts = @('TechCheck')
        $cust = Get-SafeFileName $script:Customer
        if ($cust) { $parts += $cust }
        $machine = [string]$env:COMPUTERNAME
        if ([string]::IsNullOrWhiteSpace($machine)) { $machine = 'PC' }
        $parts += $machine
        $parts += (Get-Date -Format 'yyyyMMdd-HHmm')
        $name = ($parts -join '-') + '.html'
        $Path = Join-Path -Path $script:OutDir -ChildPath $name
    }
    $html = Build-ReportHtml
    $enc = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($Path, $html, $enc)
    Write-Log ('report written: ' + $Path)
    return $Path
}

# ============================================================
#  מצב טקסט (ללא ממשק)
# ============================================================

function Invoke-CliMode {
    try { & chcp.com 65001 | Out-Null } catch { }
    try {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [Console]::OutputEncoding = $utf8
        $OutputEncoding = $utf8
    } catch { }

    Write-Host ''
    Write-Host ('  ' + $script:AppTitle + ' ' + $script:Version + '  |  ' + $script:ReadOnlyNote) -ForegroundColor Cyan
    if ($script:Customer) { Write-Host ('  לקוח: ' + $script:Customer) -ForegroundColor Gray }
    Write-Host '  סורק את המחשב...' -ForegroundColor Gray
    Collect-All

    $sys = $script:Data.System
    if ($sys) {
        Write-Host ''
        Write-Host ('  מחשב: ' + $sys.ComputerName + '  |  ' + $sys.OsCaption + ' ' + $sys.DisplayVersion + '  |  ' + $sys.Model)
        Write-Host ('  זיכרון: ' + (Fmt-Bytes $sys.TotalRam) + '  |  בשימוש ' + [string]$sys.RamUsedPct + '%  |  דלוק ' + (Fmt-Uptime $sys.UpTime))
    }

    $issues = @(Get-SortedFindings | Where-Object { $_.Level -eq 'red' -or $_.Level -eq 'amber' })
    Write-Host ''
    if ($issues.Count -eq 0) {
        Write-Host '  לא נמצאו בעיות.' -ForegroundColor Green
    } else {
        Write-Host ('  נמצאו ' + $issues.Count + ' ממצאים:') -ForegroundColor Yellow
        foreach ($f in $issues) {
            $color = 'Yellow'
            if ($f.Level -eq 'red') { $color = 'Red' }
            $plain = [string]$f.Plain
            if ([string]::IsNullOrWhiteSpace($plain)) { $plain = [string]$f.Text }
            Write-Host ('   - [' + $f.Area + '] ' + $plain) -ForegroundColor $color
        }
    }

    $path = Save-Report
    Write-Host ''
    Write-Host ('  הדוח נשמר: ' + $path) -ForegroundColor Cyan
    if (-not $NoOpen) {
        try { Start-Process -FilePath $path | Out-Null } catch { }
    }
}

# ============================================================
#  ממשק גרפי
# ============================================================

function New-Grid {
    param(
        [string[]]$Columns,
        [int[]]$Weights = @()
    )
    $g = New-Object System.Windows.Forms.DataGridView
    $g.Dock = 'Fill'
    $g.ReadOnly = $true
    $g.AllowUserToAddRows = $false
    $g.AllowUserToDeleteRows = $false
    $g.AllowUserToResizeRows = $false
    $g.RowHeadersVisible = $false
    $g.SelectionMode = [System.Windows.Forms.DataGridViewSelectionMode]::FullRowSelect
    $g.MultiSelect = $false
    $g.AutoSizeColumnsMode = [System.Windows.Forms.DataGridViewAutoSizeColumnsMode]::Fill
    $g.BackgroundColor = [System.Drawing.Color]::White
    $g.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
    $g.GridColor = [System.Drawing.Color]::FromArgb(233, 236, 240)
    $g.EnableHeadersVisualStyles = $false
    $g.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(246, 248, 250)
    $g.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(71, 84, 103)
    $g.ColumnHeadersDefaultCellStyle.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $g.ColumnHeadersHeightSizeMode = [System.Windows.Forms.DataGridViewColumnHeadersHeightSizeMode]::DisableResizing
    $g.ColumnHeadersHeight = 30
    $g.RowTemplate.Height = 25
    $g.DefaultCellStyle.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $g.DefaultCellStyle.Alignment = [System.Windows.Forms.DataGridViewContentAlignment]::MiddleRight
    $g.AlternatingRowsDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(251, 252, 253)
    $g.RightToLeft = [System.Windows.Forms.RightToLeft]::Yes

    $i = 0
    foreach ($c in $Columns) {
        $col = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $col.HeaderText = $c
        $col.SortMode = [System.Windows.Forms.DataGridViewColumnSortMode]::Automatic
        if ($Weights.Count -gt $i -and $Weights[$i] -gt 0) { $col.FillWeight = [single]$Weights[$i] }
        [void]$g.Columns.Add($col)
        $i++
    }
    return $g
}

function Set-GridRows {
    param($Grid, $Rows)
    try {
        $Grid.SuspendLayout()
        $Grid.Rows.Clear()
        if ($Rows) {
            foreach ($r in $Rows) {
                [void]$Grid.Rows.Add([object[]]$r)
            }
        }
    } finally {
        $Grid.ResumeLayout()
    }
}

function New-Card {
    param([string]$Name, [string]$Caption)
    $panel = New-Object System.Windows.Forms.Panel
    $panel.Dock = 'Fill'
    $panel.Margin = New-Object System.Windows.Forms.Padding(4)
    $panel.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
    $panel.BackColor = [System.Drawing.Color]::White

    $inner = New-Object System.Windows.Forms.TableLayoutPanel
    $inner.Dock = 'Fill'
    $inner.ColumnCount = 1
    $inner.RowCount = 2
    $rs1 = New-Object System.Windows.Forms.RowStyle
    $rs1.SizeType = [System.Windows.Forms.SizeType]::AutoSize
    [void]$inner.RowStyles.Add($rs1)
    $rs2 = New-Object System.Windows.Forms.RowStyle
    $rs2.SizeType = [System.Windows.Forms.SizeType]::Percent
    $rs2.Height = 100
    [void]$inner.RowStyles.Add($rs2)

    $cap = New-Object System.Windows.Forms.Label
    $cap.Text = $Caption
    $cap.AutoSize = $true
    $cap.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $cap.ForeColor = [System.Drawing.Color]::FromArgb(102, 112, 133)
    $cap.Margin = New-Object System.Windows.Forms.Padding(10, 8, 10, 0)

    $val = New-Object System.Windows.Forms.Label
    $val.Text = '-'
    $val.Dock = 'Fill'
    $val.Font = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold)
    $val.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
    $val.ForeColor = [System.Drawing.Color]::FromArgb(29, 35, 48)

    [void]$inner.Controls.Add($cap, 0, 0)
    [void]$inner.Controls.Add($val, 0, 1)
    [void]$panel.Controls.Add($inner)
    $script:UI.Cards[$Name] = $val
    return $panel
}

function New-Page {
    param([object[]]$Blocks)
    $tlp = New-Object System.Windows.Forms.TableLayoutPanel
    $tlp.Dock = 'Fill'
    $tlp.ColumnCount = 1
    $tlp.Padding = New-Object System.Windows.Forms.Padding(10, 8, 10, 8)
    $tlp.RowCount = ($Blocks.Count * 2)

    foreach ($b in $Blocks) {
        $r1 = New-Object System.Windows.Forms.RowStyle
        $r1.SizeType = [System.Windows.Forms.SizeType]::AutoSize
        [void]$tlp.RowStyles.Add($r1)
        $r2 = New-Object System.Windows.Forms.RowStyle
        if ($b.Weight -gt 0) {
            $r2.SizeType = [System.Windows.Forms.SizeType]::Percent
            $r2.Height = [single]$b.Weight
        } else {
            $r2.SizeType = [System.Windows.Forms.SizeType]::AutoSize
        }
        [void]$tlp.RowStyles.Add($r2)
    }

    $i = 0
    foreach ($b in $Blocks) {
        $lbl = New-Object System.Windows.Forms.Label
        $lbl.Text = [string]$b.Caption
        $lbl.AutoSize = $true
        $lbl.Font = New-Object System.Drawing.Font('Segoe UI', 9.5, [System.Drawing.FontStyle]::Bold)
        $lbl.ForeColor = [System.Drawing.Color]::FromArgb(52, 64, 84)
        $lbl.Margin = New-Object System.Windows.Forms.Padding(2, 6, 2, 4)
        [void]$tlp.Controls.Add($lbl, 0, $i)
        $i++
        if ($b.Control) {
            $b.Control.Dock = 'Fill'
            [void]$tlp.Controls.Add($b.Control, 0, $i)
        }
        $i++
    }
    return $tlp
}

function Update-Overview {
    $sys = $script:Data.System
    if ($sys) {
        if ($script:UI.Cards.ContainsKey('Uptime')) {
            $script:UI.Cards['Uptime'].Text = (Fmt-UptimeShort $sys.UpTime)
        }
        if ($script:UI.Cards.ContainsKey('Machine')) {
            $script:UI.Cards['Machine'].Text = [string]$sys.ComputerName
        }
    }

    $sto = $script:Data.Storage
    if ($sto -and $script:UI.Cards.ContainsKey('Storage')) {
        $worst = 'תקין'
        foreach ($dk in $sto.Disks) {
            if ($dk.Health -and $dk.Health -ne 'Healthy' -and $dk.Health -ne 'Unknown') { $worst = Get-HealthName $dk.Health }
            if ($null -ne $dk.Wear -and $dk.Wear -ge 80) { $worst = 'שחיקה ' + [string]$dk.Wear + '%' }
        }
        $script:UI.Cards['Storage'].Text = $worst
    }

    $hw = $script:Data.Hardware
    if ($hw -and $script:UI.Cards.ContainsKey('Devices')) {
        $n = 0
        if ($hw.ProblemDevices) { $n = @($hw.ProblemDevices).Count }
        if ($n -eq 0) { $script:UI.Cards['Devices'].Text = 'תקין' } else { $script:UI.Cards['Devices'].Text = [string]$n + ' בעיה' }
    }

    $coo = $script:Data.Cooling
    if ($script:UI.Cards.ContainsKey('Temp')) {
        if ($coo -and $coo.Available) {
            $max = 0
            foreach ($s in $coo.Sensors) {
                if ($s.Type -eq 'Temperature' -and $null -ne $s.Value -and [double]$s.Value -gt $max) { $max = [double]$s.Value }
            }
            if ($max -gt 0) { $script:UI.Cards['Temp'].Text = (Ltr ([string][math]::Round($max, 0) + '°C')) } else { $script:UI.Cards['Temp'].Text = 'אין חיישן' }
        } else {
            $script:UI.Cards['Temp'].Text = 'לא זמין'
        }
    }

    $net = $script:Data.Network
    if ($net -and $script:UI.Cards.ContainsKey('Link')) {
        $up = 0
        foreach ($a in $net.Adapters) { if ($a.Status -eq 'Up') { $up++ } }
        $script:UI.Cards['Link'].Text = [string]$up + ' פעילים'
    }

    # ממצאים
    $rows = @()
    foreach ($f in @(Get-SortedFindings)) {
        $rows += , @($f.Area, $f.Text, $f.Level)
    }
    Set-GridRows -Grid $script:UI.FindingsGrid -Rows $rows
    $idx = 0
    foreach ($f in @(Get-SortedFindings)) {
        $color = [System.Drawing.Color]::White
        if ($f.Level -eq 'red') { $color = [System.Drawing.Color]::FromArgb(254, 228, 226) }
        elseif ($f.Level -eq 'amber') { $color = [System.Drawing.Color]::FromArgb(254, 240, 199) }
        elseif ($f.Level -eq 'green') { $color = [System.Drawing.Color]::FromArgb(209, 250, 223) }
        if ($idx -lt $script:UI.FindingsGrid.Rows.Count) {
            $script:UI.FindingsGrid.Rows[$idx].DefaultCellStyle.BackColor = $color
        }
        $idx++
    }
}

function Update-Storage {
    $sto = $script:Data.Storage
    if (-not $sto) { return }
    $rows = @()
    foreach ($v in $sto.Volumes) {
        $free = (Fmt-Bytes $v.Free)
        $rows += , @($v.Letter, $v.Label, $v.Fs, (Fmt-Bytes $v.Size), $free, ([string]$v.UsedPct + '%'), (Get-HealthName $v.Health))
    }
    Set-GridRows -Grid $script:UI.VolGrid -Rows $rows

    $rows = @()
    foreach ($dk in $sto.Disks) {
        $wear = '-'
        if ($null -ne $dk.Wear) { $wear = [string]$dk.Wear + '%' }
        $temp = '-'
        if ($null -ne $dk.Temp) { $temp = (Ltr ([string]$dk.Temp + '°C')) }
        $hours = '-'
        if ($null -ne $dk.Hours) { $hours = (Fmt-Num $dk.Hours 0) }
        $rows += , @($dk.Name, $dk.Media, $dk.Bus, (Fmt-Bytes $dk.Size), (Get-HealthName $dk.Health), $wear, $temp, $hours)
    }
    Set-GridRows -Grid $script:UI.DiskGrid -Rows $rows
}

function Update-Hardware {
    $hw = $script:Data.Hardware
    if (-not $hw) { return }
    $rows = @()
    if ($hw.Cpu) {
        $rows += , @('מעבד', $hw.Cpu.Name)
        $rows += , @('ליבות / תהליכונים', ([string]$hw.Cpu.Cores + ' / ' + [string]$hw.Cpu.Threads))
        $rows += , @('מהירות מקסימלית', (Ltr ([string]$hw.Cpu.MaxClockMHz + ' MHz')))
    }
    if ($hw.Board) { $rows += , @('לוח אם', ($hw.Board.Manufacturer + ' ' + $hw.Board.Product)) }
    if ($hw.Bios) {
        $rows += , @('BIOS', ($hw.Bios.Manufacturer + ' ' + $hw.Bios.Version))
        $rows += , @('תאריך BIOS', (Fmt-Date $hw.Bios.ReleaseDate))
    }
    if ($hw.RamSlotsTotal) {
        $rows += , @('חריצי זיכרון', ([string]$hw.RamSlotsUsed + ' בשימוש מתוך ' + [string]$hw.RamSlotsTotal))
    }
    if ($hw.Battery) {
        $wear = 'לא זמין'
        if ($null -ne $hw.Battery.WearPct) { $wear = [string]$hw.Battery.WearPct + '%' }
        $rows += , @('סוללה', ('טעינה ' + [string]$hw.Battery.ChargePct + '% | בלאי ' + $wear))
        if ($hw.Battery.Cycles) { $rows += , @('מחזורי טעינה', [string]$hw.Battery.Cycles) }
    }
    Set-GridRows -Grid $script:UI.KvGrid -Rows $rows

    $rows = @()
    foreach ($m in $hw.RamModules) {
        $rows += , @($m.Slot, (Ltr ([string]$m.SizeGB + ' GB')), $m.Type, (Ltr ([string]$m.SpeedMHz + ' MHz')), $m.Manufacturer, $m.PartNumber)
    }
    Set-GridRows -Grid $script:UI.RamGrid -Rows $rows

    $rows = @()
    foreach ($g in $hw.Gpus) {
        $rows += , @($g.Name, $g.DriverVersion, (Fmt-Date $g.DriverDate), (Fmt-Bytes $g.AdapterRam), (Ltr $g.Resolution))
    }
    Set-GridRows -Grid $script:UI.GpuGrid -Rows $rows

    $rows = @()
    foreach ($pd in $hw.ProblemDevices) {
        $rows += , @($pd.Name, $pd.Class, $pd.Meaning, ('קוד ' + [string]$pd.Code))
    }
    Set-GridRows -Grid $script:UI.DevGrid -Rows $rows
    $idx = 0
    foreach ($pd in $hw.ProblemDevices) {
        $color = [System.Drawing.Color]::FromArgb(254, 240, 199)
        if ($pd.Code -eq 28 -or $pd.Code -eq 43 -or $pd.Code -eq 10) { $color = [System.Drawing.Color]::FromArgb(254, 228, 226) }
        if ($idx -lt $script:UI.DevGrid.Rows.Count) { $script:UI.DevGrid.Rows[$idx].DefaultCellStyle.BackColor = $color }
        $idx++
    }
}

function Update-Cooling {
    $coo = $script:Data.Cooling
    if (-not $coo) { return }
    if ($coo.Available) {
        $rows = @()
        foreach ($s in $coo.Sensors) {
            $typeName = $s.Type
            if ($typeName -eq 'Temperature') { $typeName = 'טמפרטורה' }
            elseif ($typeName -eq 'Fan') { $typeName = 'מאוורר' }
            elseif ($typeName -eq 'Power') { $typeName = 'הספק' }
            elseif ($typeName -eq 'Load') { $typeName = 'עומס' }
            $unit = ''
            if ($s.Type -eq 'Temperature') { $unit = '°C' }
            elseif ($s.Type -eq 'Fan') { $unit = 'RPM' }
            elseif ($s.Type -eq 'Power') { $unit = 'W' }
            elseif ($s.Type -eq 'Load') { $unit = '%' }
            $rows += , @($typeName, $s.Name, (Fmt-SensorValue $s.Value $unit))
        }
        Set-GridRows -Grid $script:UI.SensorGrid -Rows $rows
        $script:UI.CoolingNote.Text = 'מקור: ' + $coo.Source
        $script:UI.CoolingNote.Visible = $true
    } else {
        Set-GridRows -Grid $script:UI.SensorGrid -Rows @()
        $script:UI.CoolingNote.Text = 'מאווררים וטמפרטורות לא זמינים. פרטים וקישור להורדה רשמית בלשונית "קירור".'
        $script:UI.CoolingNote.Visible = $true
    }
}

function Update-Network {
    $net = $script:Data.Network
    if (-not $net) { return }
    $rows = @()
    foreach ($c in $net.Checks) {
        $res = 'נכשל'
        if ($c.Ok) { $res = 'תקין' }
        $rows += , @($c.Name, $c.Target, $res, $c.Detail)
    }
    Set-GridRows -Grid $script:UI.CheckGrid -Rows $rows
    $idx = 0
    foreach ($c in $net.Checks) {
        $color = [System.Drawing.Color]::FromArgb(254, 228, 226)
        if ($c.Ok) { $color = [System.Drawing.Color]::FromArgb(209, 250, 223) }
        if ($idx -lt $script:UI.CheckGrid.Rows.Count) { $script:UI.CheckGrid.Rows[$idx].DefaultCellStyle.BackColor = $color }
        $idx++
    }

    $rows = @()
    foreach ($a in $net.Adapters) {
        $rows += , @($a.Name, $a.Description, $a.Status, (Ltr $a.LinkSpeed), $a.Mac)
    }
    Set-GridRows -Grid $script:UI.AdapterGrid -Rows $rows

    $rows = @()
    foreach ($ic in $net.IpConfigs) {
        $rows += , @($ic.Alias, $ic.IPv4, $ic.Gateway, $ic.Dns)
    }
    Set-GridRows -Grid $script:UI.IpGrid -Rows $rows

    $txt = 'Wi-Fi: לא מחובר'
    if ($net.Wifi) {
        $txt = ('Wi-Fi: {0} | קליטה {1}% | {2} | {3}' -f $net.Wifi.Ssid, $net.Wifi.Signal, $net.Wifi.Radio, $net.Wifi.Auth)
    }
    $txt = $txt + ('   |   תעבורה מאז אתחול: הורדה {0}, העלאה {1}' -f (Fmt-Bytes $net.TotalRx), (Fmt-Bytes $net.TotalTx))
    $script:UI.NetNote.Text = $txt
}

function Update-Apps {
    $app = $script:Data.Apps
    if (-not $app) { return }
    $rows = @()
    foreach ($r in $app.Cpu) {
        $rows += , @($r.Name, [string]$r.Pid, ((Fmt-Num $r.Cpu 1) + '%'), (Ltr ((Fmt-Num $r.MemMB 0) + ' MB')), (Ltr ((Fmt-Num $r.DiskMBs 2) + ' MB/s')))
    }
    Set-GridRows -Grid $script:UI.AppGrid -Rows $rows

    $rows = @()
    foreach ($r in $app.Net) {
        $rows += , @($r.Name, [string]$r.Pid, [string]$r.Total, [string]$r.Established, $r.Remote)
    }
    Set-GridRows -Grid $script:UI.ConnGrid -Rows $rows

    $script:UI.AppNote.Text = ('חיבורי TCP: {0} | פעילים: {1} | בהאזנה: {2}   (מספר חיבורים לכל תהליך, לא נפח תעבורה)' -f $app.TotalTcp, $app.Established, $app.Listening)
}

function Update-Maintenance {
    $m = $script:Data.Maintenance
    if (-not $m) { return }

    $rows = @()
    if ($m.Updates) {
        $rows += , @('עדכון אחרון', ([string]$m.Updates.LastHotFix + ' (' + (Fmt-Date $m.Updates.LastInstalled) + ')'))
        $days = '-'
        if ($m.Updates.DaysSince -ne $null) { $days = [string]$m.Updates.DaysSince + ' ימים' }
        $rows += , @('ימים מאז עדכון', $days)
        $pending = 'לא'
        if ($m.Updates.PendingReboot) { $pending = 'כן' }
        $rows += , @('ממתין אתחול', $pending)
        $rows += , @('שירות עדכונים', [string]$m.Updates.WuService)
    }
    if ($m.Defender) {
        $rt = 'כבוי'
        if ($m.Defender.RealTime) { $rt = 'פעיל' }
        $rows += , @('הגנת זמן אמת', $rt)
        $sig = '-'
        if ($m.Defender.SignatureAge -ne $null) { $sig = [string]$m.Defender.SignatureAge + ' ימים' }
        $rows += , @('גיל חתימות אנטי-וירוס', $sig)
    }
    Set-GridRows -Grid $script:UI.UpdGrid -Rows $rows

    $rows = @()
    foreach ($st in $m.Startup) {
        $flag = ''
        if ($st.Missing) { $flag = 'שבור' } elseif ($st.Suspicious) { $flag = 'לא שגרתי' }
        $rows += , @($st.Name, $st.Source, $flag, (Ltr $st.Command))
    }
    Set-GridRows -Grid $script:UI.StartupGrid -Rows $rows

    $rows = @()
    foreach ($b in $m.BadServices) {
        $reason = 'מוגדר אוטומטי ולא רץ'
        if ($b.Reason -eq 'odd-path') { $reason = 'נתיב לא שגרתי' }
        $rows += , @($b.Name, $b.Display, (Get-ServiceStateName $b.State), $reason, (Ltr $b.Path))
    }
    Set-GridRows -Grid $script:UI.SvcGrid -Rows $rows
}

function Update-AllViews {
    Update-Overview
    Update-Storage
    Update-Hardware
    Update-Cooling
    Update-Network
    Update-Apps
    Update-Maintenance
}

function Update-LiveTick {
    if ($script:UI.Busy) { return }
    if (-not $script:UI.LiveEnabled) { return }
    try {
        $snap = Get-LiveSnapshot
        if ($snap.CpuPct -ne $null -and $script:UI.Cards.ContainsKey('Cpu')) {
            $script:UI.Cards['Cpu'].Text = [string]$snap.CpuPct + '%'
        }
        if ($snap.RamPct -ne $null -and $script:UI.Cards.ContainsKey('Ram')) {
            $script:UI.Cards['Ram'].Text = [string]$snap.RamPct + '%'
        }
        if ($snap.DiskPct -ne $null -and $script:UI.Cards.ContainsKey('Disk')) {
            $text = [string]$snap.DiskPct + '%'
            if ($snap.DiskRead -ne $null) {
                $text = $text + '  ' + (Ltr ('(' + (Fmt-Num $snap.DiskRead 1) + ' / ' + (Fmt-Num $snap.DiskWrite 1) + ' MB/s)'))
            }
            $script:UI.Cards['Disk'].Text = $text
        }
        if ($snap.NetRx -ne $null -and $script:UI.Cards.ContainsKey('Net')) {
            $script:UI.Cards['Net'].Text = (Ltr ('{0} / {1} KB/s' -f $snap.NetRx, $snap.NetTx))
        }
        $script:UI.TickCount = $script:UI.TickCount + 1
        if (($script:UI.TickCount % 2) -eq 0 -and $script:UI.Tabs.SelectedTab -eq $script:UI.TabApps) {
            $script:Data.Apps = Collect-Apps
            Update-Apps
        }
        $script:UI.Status.Text = ('עדכון אחרון: ' + (Get-Date -Format 'HH:mm:ss') + '  |  ' + $script:ReadOnlyNote)
    } catch {
        Write-Log ('live tick: ' + $_.Exception.Message)
    }
}

function Show-MainWindow {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $script:UI = @{}
    $script:UI.Cards = @{}
    $script:UI.TickCount = 0
    $script:UI.LiveEnabled = $true
    $script:UI.Busy = $false

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'TechCheck - בדיקת מחשב לטכנאי  |  קריאה בלבד'
    $form.Width = 1200
    $form.Height = 780
    $form.MinimumSize = New-Object System.Drawing.Size(1000, 640)
    $form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
    $form.RightToLeft = [System.Windows.Forms.RightToLeft]::Yes
    $form.RightToLeftLayout = $true
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $form.BackColor = [System.Drawing.Color]::FromArgb(244, 245, 247)
    $form.ShowIcon = $false

    $root = New-Object System.Windows.Forms.TableLayoutPanel
    $root.Dock = 'Fill'
    $root.ColumnCount = 1
    $root.RowCount = 4
    $rsTop = New-Object System.Windows.Forms.RowStyle
    $rsTop.SizeType = [System.Windows.Forms.SizeType]::Absolute
    $rsTop.Height = 60
    [void]$root.RowStyles.Add($rsTop)
    $rsCust = New-Object System.Windows.Forms.RowStyle
    $rsCust.SizeType = [System.Windows.Forms.SizeType]::Absolute
    $rsCust.Height = 46
    [void]$root.RowStyles.Add($rsCust)
    $rsMid = New-Object System.Windows.Forms.RowStyle
    $rsMid.SizeType = [System.Windows.Forms.SizeType]::Percent
    $rsMid.Height = 100
    [void]$root.RowStyles.Add($rsMid)
    $rsBot = New-Object System.Windows.Forms.RowStyle
    $rsBot.SizeType = [System.Windows.Forms.SizeType]::Absolute
    $rsBot.Height = 26
    [void]$root.RowStyles.Add($rsBot)

    # פס עליון
    $top = New-Object System.Windows.Forms.TableLayoutPanel
    $top.Dock = 'Fill'
    $top.ColumnCount = 2
    $top.RowCount = 1
    $tc1 = New-Object System.Windows.Forms.ColumnStyle
    $tc1.SizeType = [System.Windows.Forms.SizeType]::Percent
    $tc1.Width = 100
    [void]$top.ColumnStyles.Add($tc1)
    $tc2 = New-Object System.Windows.Forms.ColumnStyle
    $tc2.SizeType = [System.Windows.Forms.SizeType]::AutoSize
    [void]$top.ColumnStyles.Add($tc2)

    $titleBox = New-Object System.Windows.Forms.TableLayoutPanel
    $titleBox.Dock = 'Fill'
    $titleBox.ColumnCount = 1
    $titleBox.RowCount = 2
    $tr1 = New-Object System.Windows.Forms.RowStyle
    $tr1.SizeType = [System.Windows.Forms.SizeType]::AutoSize
    [void]$titleBox.RowStyles.Add($tr1)
    $tr2 = New-Object System.Windows.Forms.RowStyle
    $tr2.SizeType = [System.Windows.Forms.SizeType]::Percent
    $tr2.Height = 100
    [void]$titleBox.RowStyles.Add($tr2)

    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Text = 'TechCheck - בדיקת מחשב לטכנאי'
    $lblTitle.AutoSize = $true
    $lblTitle.Font = New-Object System.Drawing.Font('Segoe UI', 14, [System.Drawing.FontStyle]::Bold)
    $lblTitle.ForeColor = [System.Drawing.Color]::FromArgb(18, 50, 79)
    $lblTitle.Margin = New-Object System.Windows.Forms.Padding(12, 8, 4, 0)

    $lblSub = New-Object System.Windows.Forms.Label
    $lblSub.Text = $script:ReadOnlyNote
    $lblSub.AutoSize = $true
    $lblSub.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $lblSub.ForeColor = [System.Drawing.Color]::FromArgb(102, 112, 133)
    $lblSub.Margin = New-Object System.Windows.Forms.Padding(14, 0, 4, 6)

    [void]$titleBox.Controls.Add($lblTitle, 0, 0)
    [void]$titleBox.Controls.Add($lblSub, 0, 1)

    $buttons = New-Object System.Windows.Forms.FlowLayoutPanel
    $buttons.Dock = 'Fill'
    $buttons.FlowDirection = [System.Windows.Forms.FlowDirection]::RightToLeft
    $buttons.WrapContents = $false
    $buttons.Padding = New-Object System.Windows.Forms.Padding(4, 12, 8, 4)

    $btnRefresh = New-Object System.Windows.Forms.Button
    $btnRefresh.Text = 'רענון נתונים'
    $btnRefresh.AutoSize = $true
    $btnRefresh.Height = 30
    $btnRefresh.Margin = New-Object System.Windows.Forms.Padding(4)
    $btnRefresh.FlatStyle = [System.Windows.Forms.FlatStyle]::System

    $btnReport = New-Object System.Windows.Forms.Button
    $btnReport.Text = 'צור דוח HTML'
    $btnReport.AutoSize = $true
    $btnReport.Height = 30
    $btnReport.Margin = New-Object System.Windows.Forms.Padding(4)
    $btnReport.FlatStyle = [System.Windows.Forms.FlatStyle]::System

    $chkLive = New-Object System.Windows.Forms.CheckBox
    $chkLive.Text = 'עדכון חי'
    $chkLive.Checked = $true
    $chkLive.AutoSize = $true
    $chkLive.Margin = New-Object System.Windows.Forms.Padding(8, 9, 4, 4)

    $btnSaveAs = New-Object System.Windows.Forms.Button
    $btnSaveAs.Text = 'שמור בשם...'
    $btnSaveAs.AutoSize = $true
    $btnSaveAs.Height = 30
    $btnSaveAs.Margin = New-Object System.Windows.Forms.Padding(4)
    $btnSaveAs.FlatStyle = [System.Windows.Forms.FlatStyle]::System

    [void]$buttons.Controls.Add($btnReport)
    [void]$buttons.Controls.Add($btnSaveAs)
    [void]$buttons.Controls.Add($btnRefresh)
    [void]$buttons.Controls.Add($chkLive)

    [void]$top.Controls.Add($titleBox, 0, 0)
    [void]$top.Controls.Add($buttons, 1, 0)

    # --- פס לקוח וטכנאי
    $custBar = New-Object System.Windows.Forms.FlowLayoutPanel
    $custBar.Dock = 'Fill'
    $custBar.FlowDirection = [System.Windows.Forms.FlowDirection]::RightToLeft
    $custBar.WrapContents = $false
    $custBar.Padding = New-Object System.Windows.Forms.Padding(10, 9, 10, 4)
    $custBar.BackColor = [System.Drawing.Color]::White

    $lblCust = New-Object System.Windows.Forms.Label
    $lblCust.Text = 'לקוח:'
    $lblCust.AutoSize = $true
    $lblCust.Margin = New-Object System.Windows.Forms.Padding(6, 6, 2, 0)

    $txtCust = New-Object System.Windows.Forms.TextBox
    $txtCust.Width = 190
    $txtCust.Text = [string]$script:Customer
    $txtCust.Margin = New-Object System.Windows.Forms.Padding(2, 2, 14, 2)

    $lblTech = New-Object System.Windows.Forms.Label
    $lblTech.Text = 'טכנאי:'
    $lblTech.AutoSize = $true
    $lblTech.Margin = New-Object System.Windows.Forms.Padding(6, 6, 2, 0)

    $txtTech = New-Object System.Windows.Forms.TextBox
    $txtTech.Width = 140
    $txtTech.Text = [string]$script:Technician
    $txtTech.Margin = New-Object System.Windows.Forms.Padding(2, 2, 14, 2)

    $lblJob = New-Object System.Windows.Forms.Label
    $lblJob.Text = 'מס עבודה:'
    $lblJob.AutoSize = $true
    $lblJob.Margin = New-Object System.Windows.Forms.Padding(6, 6, 2, 0)

    $txtJob = New-Object System.Windows.Forms.TextBox
    $txtJob.Width = 100
    $txtJob.Text = [string]$script:JobId
    $txtJob.Margin = New-Object System.Windows.Forms.Padding(2, 2, 14, 2)

    $btnOutDir = New-Object System.Windows.Forms.Button
    $btnOutDir.Text = 'תיקיית דוח...'
    $btnOutDir.AutoSize = $true
    $btnOutDir.Margin = New-Object System.Windows.Forms.Padding(6, 2, 8, 2)
    $btnOutDir.FlatStyle = [System.Windows.Forms.FlatStyle]::System

    $lblOut = New-Object System.Windows.Forms.Label
    $lblOut.Text = ('תיקיית דוח: ' + $script:OutDir)
    $lblOut.AutoSize = $true
    $lblOut.ForeColor = [System.Drawing.Color]::FromArgb(102, 112, 133)
    $lblOut.Margin = New-Object System.Windows.Forms.Padding(6, 8, 2, 0)

    [void]$custBar.Controls.Add($lblCust)
    [void]$custBar.Controls.Add($txtCust)
    [void]$custBar.Controls.Add($lblTech)
    [void]$custBar.Controls.Add($txtTech)
    [void]$custBar.Controls.Add($lblJob)
    [void]$custBar.Controls.Add($txtJob)
    [void]$custBar.Controls.Add($btnOutDir)
    [void]$custBar.Controls.Add($lblOut)

    # לשוניות
    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $tabs.Font = New-Object System.Drawing.Font('Segoe UI', 10)
    $tabs.RightToLeftLayout = $true

    # --- סקירה
    $tabOverview = New-Object System.Windows.Forms.TabPage
    $tabOverview.Text = 'סקירה'

    $cards = New-Object System.Windows.Forms.TableLayoutPanel
    $cards.ColumnCount = 4
    $cards.RowCount = 2
    $cards.Height = 180
    $cards.Dock = 'Fill'
    for ($i = 0; $i -lt 4; $i++) {
        $ccs = New-Object System.Windows.Forms.ColumnStyle
        $ccs.SizeType = [System.Windows.Forms.SizeType]::Percent
        $ccs.Width = 25
        [void]$cards.ColumnStyles.Add($ccs)
    }
    for ($i = 0; $i -lt 2; $i++) {
        $crs = New-Object System.Windows.Forms.RowStyle
        $crs.SizeType = [System.Windows.Forms.SizeType]::Percent
        $crs.Height = 50
        [void]$cards.RowStyles.Add($crs)
    }

    [void]$cards.Controls.Add((New-Card 'Cpu' 'עומס מעבד'), 0, 0)
    [void]$cards.Controls.Add((New-Card 'Ram' 'זיכרון בשימוש'), 1, 0)
    [void]$cards.Controls.Add((New-Card 'Disk' 'פעילות דיסק'), 2, 0)
    [void]$cards.Controls.Add((New-Card 'Net' 'רשת (הורדה / העלאה)'), 3, 0)
    [void]$cards.Controls.Add((New-Card 'Uptime' 'זמן מאתחול'), 0, 1)
    [void]$cards.Controls.Add((New-Card 'Storage' 'בריאות אחסון'), 1, 1)
    [void]$cards.Controls.Add((New-Card 'Temp' 'טמפרטורה מקסימלית'), 2, 1)
    [void]$cards.Controls.Add((New-Card 'Devices' 'התקנים עם בעיה'), 3, 1)

    $findingsGrid = New-Grid -Columns @('נושא', 'ממצא', 'חומרה') -Weights @(18, 70, 12)
    $script:UI.FindingsGrid = $findingsGrid

    $tabOverview.Controls.Add((New-Page -Blocks @(
        @{ Caption = 'מדדים חיים'; Control = $cards; Weight = 0 },
        @{ Caption = 'ממצאים - מהחמור לקל'; Control = $findingsGrid; Weight = 100 }
    )))

    # --- אחסון
    $tabStorage = New-Object System.Windows.Forms.TabPage
    $tabStorage.Text = 'אחסון'
    $volGrid = New-Grid -Columns @('כונן', 'תווית', 'מערכת קבצים', 'נפח', 'פנוי', 'בשימוש', 'בריאות') -Weights @(10, 18, 14, 14, 14, 12, 18)
    $diskGrid = New-Grid -Columns @('דיסק', 'סוג', 'ממשק', 'נפח', 'בריאות', 'שחיקה', 'טמפרטורה', 'שעות עבודה') -Weights @(30, 10, 10, 12, 12, 8, 10, 8)
    $script:UI.VolGrid = $volGrid
    $script:UI.DiskGrid = $diskGrid
    $tabStorage.Controls.Add((New-Page -Blocks @(
        @{ Caption = 'נפחי דיסקים'; Control = $volGrid; Weight = 45 },
        @{ Caption = 'כוננים פיזיים: בריאות, שחיקה, טמפרטורה'; Control = $diskGrid; Weight = 55 }
    )))

    # --- חומרה
    $tabHardware = New-Object System.Windows.Forms.TabPage
    $tabHardware.Text = 'חומרה'
    $kvGrid = New-Grid -Columns @('שדה', 'ערך') -Weights @(25, 75)
    $ramGrid = New-Grid -Columns @('חריץ', 'נפח', 'סוג', 'מהירות', 'יצרן', 'מק"ט') -Weights @(12, 10, 12, 14, 24, 28)
    $gpuGrid = New-Grid -Columns @('כרטיס גרפי', 'גרסת דרייבר', 'תאריך', 'זיכרון', 'רזולוציה') -Weights @(34, 18, 16, 14, 18)
    $devGrid = New-Grid -Columns @('התקן', 'מחלקה', 'משמעות', 'קוד') -Weights @(40, 16, 30, 14)
    $script:UI.KvGrid = $kvGrid
    $script:UI.RamGrid = $ramGrid
    $script:UI.GpuGrid = $gpuGrid
    $script:UI.DevGrid = $devGrid
    $tabHardware.Controls.Add((New-Page -Blocks @(
        @{ Caption = 'מעבד, לוח אם, BIOS, סוללה'; Control = $kvGrid; Weight = 30 },
        @{ Caption = 'מודולי זיכרון'; Control = $ramGrid; Weight = 22 },
        @{ Caption = 'כרטיסים גרפיים'; Control = $gpuGrid; Weight = 22 },
        @{ Caption = 'התקנים עם קוד שגיאה (דרייבר חסר או תקלה)'; Control = $devGrid; Weight = 26 }
    )))

    # --- קירור
    $tabCooling = New-Object System.Windows.Forms.TabPage
    $tabCooling.Text = 'קירור'
    $sensorGrid = New-Grid -Columns @('סוג', 'חיישן', 'ערך') -Weights @(15, 65, 20)
    $script:UI.SensorGrid = $sensorGrid

    $coolingNote = New-Object System.Windows.Forms.Label
    $coolingNote.AutoSize = $true
    $coolingNote.Text = ''
    $coolingNote.ForeColor = [System.Drawing.Color]::FromArgb(102, 112, 133)
    $coolingNote.MaximumSize = New-Object System.Drawing.Size(900, 0)
    $script:UI.CoolingNote = $coolingNote

    $btnLhm = New-Object System.Windows.Forms.Button
    $btnLhm.Text = 'פתח את דף ההורדה הרשמי של LibreHardwareMonitor'
    $btnLhm.AutoSize = $true
    $btnLhm.Margin = New-Object System.Windows.Forms.Padding(0, 6, 0, 0)
    $btnLhm.Add_Click({
        try { Start-Process 'https://github.com/LibreHardwareMonitor/LibreHardwareMonitor/releases' } catch { }
    })

    $coolingInfo = New-Object System.Windows.Forms.TableLayoutPanel
    $coolingInfo.ColumnCount = 1
    $coolingInfo.RowCount = 3
    for ($i = 0; $i -lt 3; $i++) {
        $crs2 = New-Object System.Windows.Forms.RowStyle
        $crs2.SizeType = [System.Windows.Forms.SizeType]::AutoSize
        [void]$coolingInfo.RowStyles.Add($crs2)
    }
    [void]$coolingInfo.Controls.Add($coolingNote, 0, 0)
    [void]$coolingInfo.Controls.Add($btnLhm, 0, 1)

    $tabCooling.Controls.Add((New-Page -Blocks @(
        @{ Caption = 'חיישנים'; Control = $sensorGrid; Weight = 100 },
        @{ Caption = 'אם אין נתוני מאווררים'; Control = $coolingInfo; Weight = 0 }
    )))

    # --- רשת
    $tabNetwork = New-Object System.Windows.Forms.TabPage
    $tabNetwork.Text = 'רשת'
    $checkGrid = New-Grid -Columns @('בדיקה', 'יעד', 'תוצאה', 'פירוט') -Weights @(26, 34, 14, 26)
    $adapterGrid = New-Grid -Columns @('מתאם', 'תיאור', 'מצב', 'מהירות', 'MAC') -Weights @(18, 34, 12, 14, 22)
    $ipGrid = New-Grid -Columns @('מתאם', 'כתובת IP', 'שער', 'שרתי DNS') -Weights @(22, 26, 22, 30)
    $script:UI.CheckGrid = $checkGrid
    $script:UI.AdapterGrid = $adapterGrid
    $script:UI.IpGrid = $ipGrid

    $netNote = New-Object System.Windows.Forms.Label
    $netNote.AutoSize = $true
    $netNote.Text = ''
    $netNote.ForeColor = [System.Drawing.Color]::FromArgb(102, 112, 133)
    $script:UI.NetNote = $netNote

    $tabNetwork.Controls.Add((New-Page -Blocks @(
        @{ Caption = 'בדיקת תקלות: ראוטר, DNS, אינטרנט'; Control = $checkGrid; Weight = 28 },
        @{ Caption = 'מתאמים'; Control = $adapterGrid; Weight = 32 },
        @{ Caption = 'כתובות, שער ו-DNS'; Control = $ipGrid; Weight = 30 },
        @{ Caption = 'סיכום'; Control = $netNote; Weight = 0 }
    )))

    # --- יישומים
    $tabApps = New-Object System.Windows.Forms.TabPage
    $tabApps.Text = 'יישומים'
    $appGrid = New-Grid -Columns @('תהליך', 'PID', 'מעבד', 'זיכרון', 'דיסק') -Weights @(40, 10, 14, 16, 20)
    $connGrid = New-Grid -Columns @('תהליך', 'PID', 'חיבורים', 'פעילים', 'כתובות מרוחקות') -Weights @(22, 8, 12, 10, 48)
    $script:UI.AppGrid = $appGrid
    $script:UI.ConnGrid = $connGrid

    $appNote = New-Object System.Windows.Forms.Label
    $appNote.AutoSize = $true
    $appNote.Text = ''
    $appNote.ForeColor = [System.Drawing.Color]::FromArgb(102, 112, 133)
    $script:UI.AppNote = $appNote

    $tabApps.Controls.Add((New-Page -Blocks @(
        @{ Caption = 'צריכת מעבד, זיכרון ודיסק לפי תהליך'; Control = $appGrid; Weight = 50 },
        @{ Caption = 'חיבורי רשת לפי תהליך'; Control = $connGrid; Weight = 42 },
        @{ Caption = 'סיכום'; Control = $appNote; Weight = 0 }
    )))

    # --- תחזוקה
    $tabMaint = New-Object System.Windows.Forms.TabPage
    $tabMaint.Text = 'תחזוקה'
    $updGrid = New-Grid -Columns @('שדה', 'ערך') -Weights @(32, 68)
    $startupGrid = New-Grid -Columns @('פריט אתחול', 'מקור', 'סימון', 'פקודה') -Weights @(22, 20, 10, 48)
    $svcGrid = New-Grid -Columns @('שירות', 'תיאור', 'מצב', 'סיבה', 'נתיב') -Weights @(18, 26, 10, 16, 30)
    $script:UI.UpdGrid = $updGrid
    $script:UI.StartupGrid = $startupGrid
    $script:UI.SvcGrid = $svcGrid
    $tabMaint.Controls.Add((New-Page -Blocks @(
        @{ Caption = 'עדכונים ואבטחה'; Control = $updGrid; Weight = 26 },
        @{ Caption = 'תוכניות שעולות עם Windows'; Control = $startupGrid; Weight = 38 },
        @{ Caption = 'שירותים שדורשים בדיקה'; Control = $svcGrid; Weight = 36 }
    )))

    [void]$tabs.TabPages.Add($tabOverview)
    [void]$tabs.TabPages.Add($tabStorage)
    [void]$tabs.TabPages.Add($tabHardware)
    [void]$tabs.TabPages.Add($tabCooling)
    [void]$tabs.TabPages.Add($tabNetwork)
    [void]$tabs.TabPages.Add($tabApps)
    [void]$tabs.TabPages.Add($tabMaint)

    $status = New-Object System.Windows.Forms.Label
    $status.Text = 'מוכן'
    $status.Dock = 'Fill'
    $status.Font = New-Object System.Drawing.Font('Segoe UI', 8.5)
    $status.ForeColor = [System.Drawing.Color]::FromArgb(102, 112, 133)
    $status.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
    $status.Padding = New-Object System.Windows.Forms.Padding(8, 0, 8, 0)

    [void]$root.Controls.Add($top, 0, 0)
    [void]$root.Controls.Add($custBar, 0, 1)
    [void]$root.Controls.Add($tabs, 0, 2)
    [void]$root.Controls.Add($status, 0, 3)
    [void]$form.Controls.Add($root)

    $script:UI.Form      = $form
    $script:UI.Tabs      = $tabs
    $script:UI.TabApps   = $tabApps
    $script:UI.Status    = $status
    $script:UI.ChkLive   = $chkLive
    $script:UI.CustBox   = $txtCust
    $script:UI.TechBox   = $txtTech
    $script:UI.JobBox    = $txtJob
    $script:UI.OutLabel  = $lblOut
    $script:UI.TabMaint  = $tabMaint

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 2000
    $timer.Add_Tick({ Update-LiveTick })
    $script:UI.Timer = $timer

    $chkLive.Add_CheckedChanged({
        $script:UI.LiveEnabled = $script:UI.ChkLive.Checked
        if ($script:UI.LiveEnabled) { $script:UI.Timer.Start() } else { $script:UI.Timer.Stop() }
    })

    $btnRefresh.Add_Click({
        if ($script:UI.Busy) { return }
        $script:UI.Busy = $true
        $script:UI.Status.Text = 'סורק מחדש...'
        $script:UI.Form.Refresh()
        try {
            Collect-All
            Update-AllViews
            $script:UI.Status.Text = ('עדכון אחרון: ' + (Get-Date -Format 'HH:mm:ss'))
        } catch {
            Write-Log ('refresh: ' + $_.Exception.Message)
            $script:UI.Status.Text = 'הרענון נכשל, פרטים בקובץ הלוג'
        } finally {
            $script:UI.Busy = $false
        }
    })

    $btnReport.Add_Click({
        try {
            $script:Customer   = $script:UI.CustBox.Text.Trim()
            $script:Technician = $script:UI.TechBox.Text.Trim()
            $script:JobId      = $script:UI.JobBox.Text.Trim()
            $script:UI.Status.Text = 'בונה דוח...'
            $script:UI.Form.Refresh()
            $path = Save-Report
            $script:UI.Status.Text = ('הדוח נשמר: ' + $path)
            Start-Process -FilePath $path
        } catch {
            Write-Log ('report: ' + $_.Exception.Message)
            [System.Windows.Forms.MessageBox]::Show('יצירת הדוח נכשלה. פרטים בקובץ techcheck.log', 'שגיאה', 'OK', 'Warning') | Out-Null
        }
    })

    $btnSaveAs.Add_Click({
        try {
            $script:Customer   = $script:UI.CustBox.Text.Trim()
            $script:Technician = $script:UI.TechBox.Text.Trim()
            $script:JobId      = $script:UI.JobBox.Text.Trim()
            $dlg = New-Object System.Windows.Forms.SaveFileDialog
            $dlg.Filter = 'דוח HTML (*.html)|*.html'
            $dlg.Title = 'שמור את הדוח'
            $custName = Get-SafeFileName $script:Customer
            if (-not $custName) { $custName = 'TechCheck' }
            $dlg.FileName = ('TechCheck-' + $custName + '-' + (Get-Date -Format 'yyyyMMdd') + '.html')
            if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                $path = Save-Report -Path $dlg.FileName
                $script:UI.Status.Text = ('הדוח נשמר: ' + $path)
                Start-Process -FilePath $path
            }
        } catch {
            Write-Log ('save-as: ' + $_.Exception.Message)
            [System.Windows.Forms.MessageBox]::Show('שמירת הדוח נכשלה. פרטים בקובץ techcheck.log', 'שגיאה', 'OK', 'Warning') | Out-Null
        }
    })

    $btnOutDir.Add_Click({
        try {
            $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
            $dlg.Description = 'בחר תיקייה לשמירת דוחות'
            if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                if (Test-WritableFolder $dlg.SelectedPath) {
                    $script:OutDir = $dlg.SelectedPath
                    $script:UI.OutLabel.Text = ('תיקיית דוח: ' + $script:OutDir)
                    Write-Log ('outdir changed: ' + $script:OutDir)
                } else {
                    [System.Windows.Forms.MessageBox]::Show('אין הרשאת כתיבה בתיקייה שנבחרה.', 'שגיאה', 'OK', 'Warning') | Out-Null
                }
            }
        } catch { }
    })

    $tabs.Add_SelectedIndexChanged({
        try {
            if ($script:UI.Tabs.SelectedTab -eq $script:UI.TabApps) { Update-Apps }
            if ($script:UI.Tabs.SelectedTab -eq $script:UI.TabMaint) { Update-Maintenance }
        } catch { }
    })

    $form.Add_Shown({
        $script:UI.Status.Text = 'סורק את המחשב בפעם הראשונה, זה לוקח כמה שניות...'
        $script:UI.Form.Refresh()
        $script:UI.Busy = $true
        try {
            Collect-All
            Update-AllViews
        } catch {
            Write-Log ('initial scan: ' + $_.Exception.Message)
        } finally {
            $script:UI.Busy = $false
        }
        $script:UI.Status.Text = ('עדכון אחרון: ' + (Get-Date -Format 'HH:mm:ss') + '  |  ' + $script:ReadOnlyNote)
        $script:UI.Timer.Start()
    })

    $form.Add_FormClosing({
        try { $script:UI.Timer.Stop() } catch { }
    })

    [void]$form.ShowDialog()
}

# ============================================================
#  נקודת כניסה
# ============================================================
if ($Cli -or $env:TECHCHECK_MODE -eq 'cli') {
    Invoke-CliMode
    return
}

try {
    Show-MainWindow
} catch {
    Write-Log ('gui failed: ' + $_.Exception.Message)
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $msg = 'לא ניתן לפתוח את הממשק הגרפי.' + [Environment]::NewLine + [Environment]::NewLine +
               $_.Exception.Message + [Environment]::NewLine + [Environment]::NewLine +
               'אפשר להפיק דוח בלי ממשק: Start-CLI.bat' + [Environment]::NewLine +
               ('קובץ לוג: ' + $script:LogPath)
        [System.Windows.Forms.MessageBox]::Show($msg, 'TechCheck', 'OK', 'Error') | Out-Null
    } catch { }
    Invoke-CliMode
}
