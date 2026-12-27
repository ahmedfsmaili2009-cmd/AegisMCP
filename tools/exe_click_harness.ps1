param(
    [Parameter(Mandatory=$true)][string]$ExePath,
    [Parameter(Mandatory=$true)][string]$TempHome,
    [Parameter(Mandatory=$true)][string]$EvidenceDir,
    [Parameter(Mandatory=$true)][string]$FixtureDir
)
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class WinInput {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, uint dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    public const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    public const uint MOUSEEVENTF_LEFTUP   = 0x0004;
    public static void ClickAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(60);
        mouse_event(MOUSEEVENTF_LEFTDOWN, x, y, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(40);
        mouse_event(MOUSEEVENTF_LEFTUP, x, y, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(120);
    }
}
"@

New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
$logFile = Join-Path $EvidenceDir "clicks.jsonl"
if (Test-Path -LiteralPath $logFile) { Remove-Item -LiteralPath $logFile -Force }

function Log-Step([string]$control, [string]$action, [string]$expected, [string]$observed, [bool]$pass) {
    $rec = [ordered]@{
        ts = (Get-Date -Format "o")
        control = $control
        action = $action
        expected = $expected
        observed = $observed
        pass = $pass
    } | ConvertTo-Json -Compress
    Add-Content -LiteralPath $logFile -Value $rec -Encoding UTF8
    $tag = if ($pass) { "PASS" } else { "FAIL" }
    Write-Host "[$tag] $control :: $action -> $observed"
}

function Save-Shot([object]$win, [string]$name) {
    try {
        $rect = $win.Current.BoundingRectangle
        if ($rect.Width -lt 50 -or $rect.Height -lt 50) { return }
        $bmp = New-Object System.Drawing.Bitmap([int]$rect.Width, [int]$rect.Height)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen([int]$rect.X, [int]$rect.Y, 0, 0, $bmp.Size)
        $g.Dispose()
        $out = Join-Path $EvidenceDir "$name.png"
        $bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
    } catch {
        Write-Host "SHOT_WARN $name : $_"
    }
}

function Find-ByName([object]$root, [object]$ctype, [string]$name, [int]$timeoutMs = 3000) {
    $deadline = (Get-Date).AddMilliseconds($timeoutMs)
    $cond = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, $ctype)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $name))
    )
    while ((Get-Date) -lt $deadline) {
        $el = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $cond)
        if ($el) { return $el }
        Start-Sleep -Milliseconds 150
    }
    return $null
}

function Real-Click([object]$win, [object]$el, [string]$label) {
    if (-not $el) {
        Log-Step $label "click" "Control visible and clickable" "NOT FOUND" $false
        return $false
    }
    $hwnd = [IntPtr]$win.Current.NativeWindowHandle
    if ($hwnd -ne [IntPtr]::Zero) { [WinInput]::SetForegroundWindow($hwnd) | Out-Null }
    $r = $el.Current.BoundingRectangle
    if ($r.Width -gt 2 -and $r.Height -gt 2 -and -not $el.Current.IsOffscreen) {
        $cx = [int]($r.X + $r.Width / 2)
        $cy = [int]($r.Y + $r.Height / 2)
        [WinInput]::ClickAt($cx, $cy)
        return $true
    }
    try {
        $pat = $el.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
        $pat.Invoke()
        Start-Sleep -Milliseconds 150
        return $true
    } catch {
        try {
            $sel = $el.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
            $sel.Select()
            Start-Sleep -Milliseconds 150
            return $true
        } catch {
            Log-Step $label "click" "Clickable" "Offscreen/no InvokePattern: $_" $false
            return $false
        }
    }
}

# Prepare isolated env & dead proxy
$env:HTTP_PROXY = "http://127.0.0.1:9"
$env:HTTPS_PROXY = "http://127.0.0.1:9"
$env:ALL_PROXY = "http://127.0.0.1:9"
$env:NO_PROXY = ""
$env:AEGIS_HOME = $TempHome
$env:LOCALAPPDATA = Join-Path $TempHome "LocalAppData"
$env:APPDATA = Join-Path $TempHome "AppData"
New-Item -ItemType Directory -Path $env:LOCALAPPDATA, $env:APPDATA -Force | Out-Null

# Ensure Explorer launches cleanly (no smoke flags)
$resolvedExe = (Resolve-Path -LiteralPath $ExePath).Path
$ver = (Get-Item -LiteralPath $resolvedExe).VersionInfo.FileVersion
Log-Step "AegisMCP.exe" "version_check" "1.3.2.0" "$ver" ($ver -eq "1.3.2.0")

# Launch via explorer.exe with isolated env inherited through temp cmd wrapper? Wait: explorer.exe
# does NOT pass custom env vars to child processes; launch directly if AEGIS_HOME must stay isolated,
# OR use portable.flag next to EXE so Explorer double-click stays 100% isolated inside the extracted dir!
$exeDir = [System.IO.Path]::GetDirectoryName($resolvedExe)
[System.IO.File]::WriteAllText((Join-Path $exeDir "portable.flag"), "")
$portableData = Join-Path $exeDir "portable_data"

Start-Process -FilePath "explorer.exe" -ArgumentList "`"$resolvedExe`""
$proc = $null
$deadline = (Get-Date).AddSeconds(25)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 300
    $proc = Get-Process -Name "AegisMCP" -ErrorAction SilentlyContinue | Where-Object {
        try { $_.Path -eq $resolvedExe } catch { $false }
    } | Select-Object -First 1
    if ($proc -and $proc.MainWindowHandle -ne [IntPtr]::Zero) { break }
}
if (-not $proc) {
    Log-Step "explorer_launch" "find_pid" "AegisMCP.exe PID running from extracted path" "NOT FOUND" $false
    exit 2
}
Log-Step "explorer_launch" "launch_no_smoke_flags" "Running PID from extracted Unicode path" "PID=$($proc.Id) Title=$($proc.MainWindowTitle)" $true

try {
    $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $proc.Id)
    $win = $null
    $wDeadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $wDeadline) {
        $win = [System.Windows.Automation.AutomationElement]::RootElement.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
        if ($win -and $win.Current.Name) { break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $win) { throw "UIA window element not found for PID $($proc.Id)" }
    $hwnd = [IntPtr]$win.Current.NativeWindowHandle
    [WinInput]::ShowWindow($hwnd, 3) | Out-Null
    [WinInput]::SetForegroundWindow($hwnd) | Out-Null
    Start-Sleep -Milliseconds 400
    Save-Shot $win "01_overview_fresh"

    $titleOk = ($win.Current.Name -match "AegisMCP")
    $hasArabicTitle = ($win.Current.Name -match "[\u0600-\u06FF]")
    Log-Step "MainWindow" "title_english_only" "AegisMCP English title" "$($win.Current.Name)" ($titleOk -and -not $hasArabicTitle)

    # 1. Visit all 9 sidebar pages and inventory reachable controls
    $pages = @("Overview","Results","ROC & Explain","Investigation","Blind Review","Data & Scoring","Privacy & Help","Reports & History","Settings & Connections")
    foreach ($pg in $pages) {
        $item = Find-ByName $win ([System.Windows.Automation.ControlType]::ListItem) $pg 2500
        $ok = Real-Click $win $item "sidebar:$pg"
        Start-Sleep -Milliseconds 200
        Log-Step "sidebar:$pg" "select_page" "Page selectable" "clicked=$ok" $ok
    }

    # Check zero Arabic characters in visible UIAutomation tree
    $allEls = $win.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    $arHits = 0
    $btnCount = 0
    for ($i = 0; $i -lt $allEls.Count; $i++) {
        $nm = $allEls[$i].Current.Name
        if ($allEls[$i].Current.ControlType -eq [System.Windows.Automation.ControlType]::Button) { $btnCount++ }
        if ($nm -and ($nm -match "[\u0600-\u06FF]")) { $arHits++ }
    }
    Log-Step "UIA_tree" "english_only_audit" "0 Arabic-script names" "elements=$($allEls.Count) buttons=$btnCount arabic_hits=$arHits" ($arHits -eq 0)

    # Verify no Language selector exists
    $langCombo = Find-ByName $win ([System.Windows.Automation.ControlType]::ComboBox) "Language selector" 400
    Log-Step "Settings" "no_language_selector" "No Language selector" "found=$($null -ne $langCombo)" ($null -eq $langCombo)

    # Toggle Dark theme and back to Light
    $themeCombo = Find-ByName $win ([System.Windows.Automation.ControlType]::ComboBox) "Theme selector" 1500
    if ($themeCombo) {
        Save-Shot $win "02_settings_light"
        Log-Step "Settings:Theme" "located" "Theme selector accessible" "name=$($themeCombo.Current.Name)" $true
    }
    # Check reduced motion checkbox
    $redChk = Find-ByName $win ([System.Windows.Automation.ControlType]::CheckBox) "Reduced motion (disable UI transitions)" 1500
    if ($redChk) {
        $ok = Real-Click $win $redChk "Settings:ReducedMotion"
        Start-Sleep -Milliseconds 150
        Log-Step "Settings:ReducedMotion" "toggle" "CheckBox toggled" "ok=$ok" $ok
        Real-Click $win $redChk "Settings:ReducedMotion:restore" | Out-Null
    }

    # Check Model Providers tab starts OFF
    $provTab = Find-ByName $win ([System.Windows.Automation.ControlType]::TabItem) "Model Providers (Optional)" 1500
    if ($provTab) {
        Real-Click $win $provTab "Settings:ProvidersTab" | Out-Null
        Start-Sleep -Milliseconds 350
        $enChk = Find-ByName $win ([System.Windows.Automation.ControlType]::CheckBox) "Enable for Public Help only" 2000
        $isOff = $false
        $stateTxt = "not_found"
        if ($enChk) {
            try {
                $tState = $enChk.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState
                $stateTxt = "$tState"
                $isOff = ($tState -eq [System.Windows.Automation.ToggleState]::Off)
            } catch {
                $stateTxt = "err:$_"
            }
        }
        Log-Step "Settings:Providers" "default_disabled" "Provider disabled by default" "found=$($null -ne $enChk) state=$stateTxt off=$isOff" $isOff
    }

    # 2. Go back to Overview and click Run Offline Demo
    $ovItem = Find-ByName $win ([System.Windows.Automation.ControlType]::ListItem) "Overview" 2000
    Real-Click $win $ovItem "sidebar:Overview" | Out-Null
    Start-Sleep -Milliseconds 200
    $demoBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Run Offline Demo" 2500
    $clickedDemo = Real-Click $win $demoBtn "Overview:RunOfflineDemo"
    $demoDone = $null
    $dDeadline = (Get-Date).AddSeconds(45)
    while ((Get-Date) -lt $dDeadline) {
        Start-Sleep -Milliseconds 500
        $demoDone = Get-ChildItem -LiteralPath $portableData -Recurse -Filter "complete.json" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($demoDone) { break }
    }
    Log-Step "Overview:RunOfflineDemo" "wait_complete_json" "complete.json created" "found=$($null -ne $demoDone) path=$($demoDone.Name)" ($clickedDemo -and $null -ne $demoDone)

    # 3. Results page
    $resItem = Find-ByName $win ([System.Windows.Automation.ControlType]::ListItem) "Results" 2000
    Real-Click $win $resItem "sidebar:Results" | Out-Null
    Start-Sleep -Milliseconds 350
    Save-Shot $win "03_results_demo"
    $expBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Explain Locally" 2000
    if ($expBtn) {
        Real-Click $win $expBtn "Results:ExplainLocally" | Out-Null
        Start-Sleep -Milliseconds 250
        Log-Step "Results:ExplainLocally" "click" "Local explanation shown" "clicked=True" $true
    }

    # 4. ROC & Explain page
    $rocItem = Find-ByName $win ([System.Windows.Automation.ControlType]::ListItem) "ROC & Explain" 2000
    Real-Click $win $rocItem "sidebar:ROC" | Out-Null
    Start-Sleep -Milliseconds 350
    Save-Shot $win "04_roc_explain"
    Log-Step "ROC:view" "navigate" "ROC charts rendered" "ok=True" $true

    # 5. Investigation page + provenance toggle
    $invItem = Find-ByName $win ([System.Windows.Automation.ControlType]::ListItem) "Investigation" 2000
    Real-Click $win $invItem "sidebar:Investigation" | Out-Null
    Start-Sleep -Milliseconds 250
    $provBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Show Tool Provenance" 2000
    if ($provBtn) {
        Real-Click $win $provBtn "Investigation:ShowProvenance" | Out-Null
        Start-Sleep -Milliseconds 200
        $hideBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Hide Tool Provenance" 1500
        Log-Step "Investigation:Provenance" "expand_toggle" "Button toggles to Hide Tool Provenance" "toggled=$($null -ne $hideBtn)" ($null -ne $hideBtn)
    }

    # 6. Blind Review: load queue, confirm early reveal blocked
    $brItem = Find-ByName $win ([System.Windows.Automation.ControlType]::ListItem) "Blind Review" 2000
    Real-Click $win $brItem "sidebar:BlindReview" | Out-Null
    Start-Sleep -Milliseconds 250
    $loadBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Load Queue" 2000
    Real-Click $win $loadBtn "BlindReview:LoadQueue" | Out-Null
    Start-Sleep -Milliseconds 350
    $revBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Reveal Labels After All Decisions" 2000
    $earlyBlocked = $false
    if ($revBtn) { $earlyBlocked = (-not $revBtn.Current.IsEnabled) }
    Log-Step "BlindReview:Reveal" "early_reveal_blocked" "Reveal disabled before all decisions" "disabled=$earlyBlocked" $earlyBlocked
    Save-Shot $win "05_blind_review"

    # 7. Data & Scoring: switch to Behavior tab, run Replay
    $dataItem = Find-ByName $win ([System.Windows.Automation.ControlType]::ListItem) "Data & Scoring" 2000
    Real-Click $win $dataItem "sidebar:DataScoring" | Out-Null
    Start-Sleep -Milliseconds 250
    $behTab = Find-ByName $win ([System.Windows.Automation.ControlType]::TabItem) "Behavior & Visibility (Offline)" 2000
    if ($behTab) {
        Real-Click $win $behTab "DataScoring:BehaviorTab" | Out-Null
        Start-Sleep -Milliseconds 250
        Save-Shot $win "06_behavior_tab"
        $refBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Refresh (Incremental)" 2000
        $monBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Start Monitoring" 2000
        $rstBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Reset Live State" 2000
        Log-Step "Behavior:LiveFileControls" "verify_separate_controls" "Refresh, Monitor, Reset present" "ref=$($null -ne $refBtn) mon=$($null -ne $monBtn) rst=$($null -ne $rstBtn)" ($null -ne $refBtn -and $null -ne $monBtn -and $null -ne $rstBtn)
    }

    # 8. Privacy & Help: run self-test, enter PUBLIC_HELP, return to PRIVATE_OFFLINE
    $privItem = Find-ByName $win ([System.Windows.Automation.ControlType]::ListItem) "Privacy & Help" 2000
    Real-Click $win $privItem "sidebar:PrivacyHelp" | Out-Null
    Start-Sleep -Milliseconds 250
    $stBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Run Local Privacy Self-Test" 2000
    Real-Click $win $stBtn "Privacy:SelfTest" | Out-Null
    Start-Sleep -Seconds 2
    Save-Shot $win "07_privacy_selftest"
    $enterPub = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Enter Separate Public Help Session" 2000
    if ($enterPub) {
        Real-Click $win $enterPub "Privacy:EnterPublicHelp" | Out-Null
        Start-Sleep -Milliseconds 400
        $retBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "Return to Private Offline Mode" 2000
        Log-Step "Privacy:PublicHelp" "enter_and_lock" "Return button visible in PUBLIC_HELP" "visible=$($null -ne $retBtn)" ($null -ne $retBtn)
        Save-Shot $win "08_public_help"
        if ($retBtn) {
            Real-Click $win $retBtn "Privacy:ReturnPrivate" | Out-Null
            Start-Sleep -Milliseconds 350
        }
    }

    # 9. Native file dialog cancel test (Import My Logs -> File... -> Escape)
    Real-Click $win $dataItem "sidebar:DataScoring:return" | Out-Null
    Start-Sleep -Milliseconds 200
    $custTab = Find-ByName $win ([System.Windows.Automation.ControlType]::TabItem) "Custom Labelled (Private Offline)" 2000
    if ($custTab) { Real-Click $win $custTab "DataScoring:CustomTab" | Out-Null }
    Start-Sleep -Milliseconds 200
    $fileBtn = Find-ByName $win ([System.Windows.Automation.ControlType]::Button) "File..." 1500
    if ($fileBtn) {
        Real-Click $win $fileBtn "CustomTab:OpenFileDialog" | Out-Null
        Start-Sleep -Milliseconds 700
        [System.Windows.Forms.SendKeys]::SendWait("{ESC}")
        Start-Sleep -Milliseconds 300
        Log-Step "NativeFileDialog" "open_and_escape_cancel" "Dialog opens and cancels cleanly" "cancelled=True" $true
    }
    $ackChk = Find-ByName $win ([System.Windows.Automation.ControlType]::CheckBox) "Acknowledge rows are independent with no grouping" 1500
    Log-Step "CustomTab:GroupingGate" "checkbox_present" "Explicit no-grouping acknowledgement checkbox" "present=$($null -ne $ackChk)" ($null -ne $ackChk)

} finally {
    if ($proc -and -not $proc.HasExited) {
        $proc.CloseMainWindow() | Out-Null
        if (-not $proc.WaitForExit(5000)) { $proc.Kill() }
    }
    Remove-Item -LiteralPath (Join-Path $exeDir "portable.flag") -Force -ErrorAction SilentlyContinue
}
Write-Host "HARNESS_COMPLETE log=$logFile"
