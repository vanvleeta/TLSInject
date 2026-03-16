## This is mostly AI generated garbage. Use at your own risk. Enumerates the $TargetDirectory and lists binaries with TLS data directory.

## --- PARAMETERS & SETUP ---
$TargetDirectory = "$env:windir\System32"
$OutputFile = ".\TLS_Executables_Report.txt"

# PE File Structure Offsets and Constants (relative to file start)
# All values are in hexadecimal unless otherwise noted.
$DOS_HEADER_END = 0x3C # Location of the e_lfanew field (start of PE Signature)
$PE_SIGNATURE_SIZE = 4
$FILE_HEADER_SIZE = 20 # 0x14
$OPTIONAL_HEADER_OFFSET = $PE_SIGNATURE_SIZE + $FILE_HEADER_SIZE
$DATA_DIRECTORY_OFFSET_PE32 = 0x60 # Offset to Data Directory array in a 32-bit optional header
$DATA_DIRECTORY_OFFSET_PE64 = 0x70 # Offset to Data Directory array in a 64-bit optional header
$DATA_DIRECTORY_ENTRY_SIZE = 8 # 2x 4-byte fields (RVA + Size)
$DATA_DIRECTORY_ENTRY_RVA_SIZE = 4 # 4-byte field holding the RVA
$TLS_DIRECTORY_INDEX = 9 # TLS is the 10th entry (0-indexed)

## --- FUNCTION TO CHECK EXECUTABLE ---
function Test-PEHasTLS {
    param(
        [Parameter(Mandatory=$true)]
        [string]$FilePath
    )

    # Use a FileStream for efficient byte-level access
    try {
        $stream = [System.IO.FileStream]::new($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read)

        # 1. Read e_lfanew (Offset to PE Signature)
        $stream.Seek($DOS_HEADER_END, [System.IO.SeekOrigin]::Begin) | out-null
        $PE_Signature_Address_Bytes = New-Object byte[] 4
        $stream.Read($PE_Signature_Address_Bytes, 0, 4) | out-null
        $PE_Signature_Address = [System.BitConverter]::ToInt32($PE_Signature_Address_Bytes, 0)

        # 2. Read Magic Number (PE32 or PE64)
        $stream.Seek($PE_Signature_Address + $OPTIONAL_HEADER_OFFSET, [System.IO.SeekOrigin]::Begin) | out-null
        $MagicNumber_Bytes = New-Object byte[] 2
        $stream.Read($MagicNumber_Bytes, 0, 2) | out-null
        $MagicNumber = [System.BitConverter]::ToInt16($MagicNumber_Bytes, 0)

        # 3. Determine the Data Directory start offset
        $DataDirectory_Start = 0
        if ($MagicNumber -eq 0x010B) { # PE32
            $DataDirectory_Start = $PE_Signature_Address + $OPTIONAL_HEADER_OFFSET + $DATA_DIRECTORY_OFFSET_PE32
        } elseif ($MagicNumber -eq 0x020B) { # PE32+ (PE64)
            $DataDirectory_Start = $PE_Signature_Address + $OPTIONAL_HEADER_OFFSET + $DATA_DIRECTORY_OFFSET_PE64
        } else {
            # Not a recognized PE format or corrupted header
            $stream.Dispose()
            return $false
        }

        # 4. Read the TLS Directory Entry (RVA and Size)
        $TLS_Directory_Offset = $DataDirectory_Start + ($TLS_DIRECTORY_INDEX * $DATA_DIRECTORY_ENTRY_SIZE)
        $stream.Seek($TLS_Directory_Offset, [System.IO.SeekOrigin]::Begin) | out-null
        $TLS_Directory_Entry_Bytes = New-Object byte[] $DATA_DIRECTORY_ENTRY_SIZE
        $stream.Read($TLS_Directory_Entry_Bytes, 0, $DATA_DIRECTORY_ENTRY_SIZE) | out-null

        #$hex = ( $TLS_Directory_Entry_Bytes | ForEach-Object { $_.ToString("X2") }) -join ''
        #write-host $hex

        # 5. Check the RVA (Relative Virtual Address)
        # If the RVA is non-zero, the TLS directory exists.
        $TLS_RVA = [System.BitConverter]::ToInt32($TLS_Directory_Entry_Bytes, 0)
        return ($TLS_RVA -ne 0)

    } catch {
        # Catch non-PE files, access denied, or corrupted files
        # Write-Warning "Error processing file '$FilePath': $($_.Exception.Message)"
        return $false
    } finally {
        if ($stream) {
            $stream.Dispose()
        }
    }
}

## --- MAIN EXECUTION ---
Write-Host "Starting scan for executables with a TLS Directory in '$TargetDirectory'..."
$Results = @()

# Get all files with .exe extension, excluding Access Denied errors
$Executables = Get-ChildItem -Path $TargetDirectory -Filter "*.exe" -Force -ErrorAction SilentlyContinue

foreach ($File in $Executables) {
    if (Test-PEHasTLS -FilePath $File.FullName) {
        $Results += $File.FullName
        Write-Host "  [+] Found: $($File.Name)" -ForegroundColor Green
    }
}

## --- OUTPUT REPORT ---
if ($Results.Count -gt 0) {
    $Results | Out-File $OutputFile -Encoding UTF8
    Write-Host "---"
    Write-Host "Scan Complete: Found $($Results.Count) executables with a TLS directory."
    Write-Host "Report saved to '$OutputFile'"
} else {
    Write-Host "---"
    Write-Host "Scan Complete: No executables with a TLS directory found in the target directory."
}