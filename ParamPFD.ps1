class PFDHeader {
    [uint64] $magic
    [uint64] $version
}

class PFDSignature {
    [byte[]] $bottom_hash
    [byte[]] $top_hash
    [byte[]] $hash_key
    [byte[]] $padding

    [byte[]] Buffer() {
        $data = [byte[]]::new(64)
        [Array]::Copy($this.bottom_hash, 0, $data, 0, 20)
        [Array]::Copy($this.top_hash, 0, $data, 20, 20)
        [Array]::Copy($this.hash_key, 0, $data, 40, 20)
        [Array]::Copy($this.padding, 0, $data, 60, 4)
        return $data
    }
}

class PFDHashTable {
    [uint64] $capacity
    [uint64] $num_reserved
    [uint64] $num_used
    [System.Collections.Generic.List[uint64]] $entries

    [byte[]] Buffer() {
        $ms = [System.IO.MemoryStream]::new()
        $bw = [System.IO.BinaryWriter]::new($ms)

        try {
            $bw.Write([PS3Crypto]::SwapByteOrder($this.capacity))
            $bw.Write([PS3Crypto]::SwapByteOrder($this.num_reserved))
            $bw.Write([PS3Crypto]::SwapByteOrder($this.num_used))

            foreach($value in $this.entries) {
                $bw.Write([PS3Crypto]::SwapByteOrder($value))
            }

            return $ms.ToArray()
        }
        finally {
            $bw.Dispose()
            $ms.Dispose()
        }
    }
}

class PFDEntry {
    [uint64] $addition_entry
    [string] $file_name
    [byte[]] $padding_0
    [byte[]] $key
    [System.Collections.Generic.List[byte[]]] $file_hashes
    [byte[]] $padding_1
    [uint64] $file_size

    [byte[]] Buffer() {
        $ms = [System.IO.MemoryStream]::new()
        $bw = [System.IO.BinaryWriter]::new($ms)

        try {
            $bw.Write([PS3Crypto]::SwapByteOrder($this.addition_entry))

            $name = [byte[]]::new(65)
            $buf = [System.Text.Encoding]::ASCII.GetBytes($this.file_name)
            [Array]::Copy($buf, 0, $name, 0, [Math]::Min($buf.Length, 65))
            $bw.Write($name)

            $bw.Write($this.padding_0)
            $bw.Write($this.key)

            foreach($hash in $this.file_hashes) {
                $bw.Write($hash)
            }

            $bw.Write($this.padding_1)
            $bw.Write([PS3Crypto]::SwapByteOrder($this.file_size))

            return $ms.ToArray()
        }
        finally {
            $bw.Dispose()
            $ms.Dispose()
        }
    }

    [byte[]] BufferForHash() {
        $ms = [System.IO.MemoryStream]::new()
        $bw = [System.IO.BinaryWriter]::new($ms)

        try {
            $name = [byte[]]::new(65)
            $buf = [System.Text.Encoding]::ASCII.GetBytes($this.file_name)
            [Array]::Copy($buf, 0, $name, 0, [Math]::Min($buf.Length, 65))
            $bw.Write($name)

            $bw.Write($this.key)

            foreach($hash in $this.file_hashes) {
                $bw.Write($hash)
            }

            $bw.Write($this.padding_1)
            $bw.Write([PS3Crypto]::SwapByteOrder($this.file_size))

            return $ms.ToArray()
        }
        finally {
            $bw.Dispose()
            $ms.Dispose()
        }
    }
}

class PFDEntrySignatureTable {
    [System.Collections.Generic.List[byte[]]] $hashes

    [byte[]] Buffer() {
        $buffer = [byte[]]::new($this.hashes.Count * 20)

        for($i = 0; $i -lt $this.hashes.Count; $i++) {
            [Array]::Copy($this.hashes[$i], 0, $buffer, $i * 20, 20)
        }

        return $buffer
    }
}

class ParamPFD {
    hidden [string] $root
    hidden [byte[]] $hash_secure_file_id
    hidden [byte[]] $real_key
    hidden [byte[]] $pfd_header_iv
    hidden [PFDHeader] $pfd_header
    hidden [PFDSignature] $pfd_signature
    hidden [PFDHashTable] $pfd_hash_table
    hidden [System.Collections.Generic.List[PFDEntry]] $pfd_entries
    hidden [PFDEntrySignatureTable] $pfd_signature_table

    ParamPFD([string] $dir, [string] $secFileId) {
        $this.root = $dir
        $this.hash_secure_file_id = [ParamPFD]::GenerateHashKeyForSecureFileID($secFileId)

        $path = [System.IO.Path]::Combine($this.root, "PARAM.PFD")
        $br = [System.IO.BinaryReader]::new([System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read))

        try {
            $this.pfd_header = [PFDHeader]::new()
            $this.pfd_header.magic = [PS3Crypto]::SwapByteOrder($br.ReadUInt64())
            $this.pfd_header.version = [PS3Crypto]::SwapByteOrder($br.ReadUInt64())

            if($this.pfd_header.magic -ne [uint64] 0x50464442) {
                throw "Invalid PFD file"
            }

            if($this.pfd_header.version -ne 3 -and $this.pfd_header.version -ne 4) {
                throw "Unsupported PFD version"
            }

            $this.pfd_header_iv = $br.ReadBytes(16)
            $decryptedHeader = [PS3Crypto]::DecryptWithPortability($this.pfd_header_iv, $br.ReadBytes(64))

            $this.pfd_signature = [PFDSignature]::new()
            $this.pfd_signature.bottom_hash = [byte[]]::new(20)
            $this.pfd_signature.top_hash = [byte[]]::new(20)
            $this.pfd_signature.hash_key = [byte[]]::new(20)
            $this.pfd_signature.padding = [byte[]]::new(4)

            [Array]::Copy($decryptedHeader, 0, $this.pfd_signature.bottom_hash, 0, 20)
            [Array]::Copy($decryptedHeader, 20, $this.pfd_signature.top_hash, 0, 20)
            [Array]::Copy($decryptedHeader, 40, $this.pfd_signature.hash_key, 0, 20)
            [Array]::Copy($decryptedHeader, 60, $this.pfd_signature.padding, 0, 4)

            if($this.pfd_header.version -eq 3) {
                $this.real_key = $this.pfd_signature.hash_key
            }
            else {
                $this.real_key = [PS3Crypto]::GetHMACSHA1([PS3Crypto]::keygen_key, $this.pfd_signature.hash_key)
            }

            $this.pfd_hash_table = [PFDHashTable]::new()
            $this.pfd_hash_table.capacity = [PS3Crypto]::SwapByteOrder($br.ReadUInt64())
            $this.pfd_hash_table.num_reserved = [PS3Crypto]::SwapByteOrder($br.ReadUInt64())
            $this.pfd_hash_table.num_used = [PS3Crypto]::SwapByteOrder($br.ReadUInt64())
            $this.pfd_hash_table.entries = [System.Collections.Generic.List[uint64]]::new()

            for([uint64] $i = 0; $i -lt $this.pfd_hash_table.capacity; $i++) {
                $this.pfd_hash_table.entries.Add([PS3Crypto]::SwapByteOrder($br.ReadUInt64()))
            }

            $this.pfd_entries = [System.Collections.Generic.List[PFDEntry]]::new()

            for([uint64] $i = 0; $i -lt $this.pfd_hash_table.num_used; $i++) {
                $entry = [PFDEntry]::new()
                $entry.addition_entry = [PS3Crypto]::SwapByteOrder($br.ReadUInt64())
                $entry.file_name = [System.Text.Encoding]::ASCII.GetString($br.ReadBytes(65)).Replace([string] [char] 0, "")
                $entry.padding_0 = $br.ReadBytes(7)
                $entry.key = $br.ReadBytes(64)
                $entry.file_hashes = [System.Collections.Generic.List[byte[]]]::new()

                for($j = 0; $j -lt 4; $j++) {
                    $entry.file_hashes.Add($br.ReadBytes(20))
                }

                $entry.padding_1 = $br.ReadBytes(40)
                $entry.file_size = [PS3Crypto]::SwapByteOrder($br.ReadUInt64())
                $this.pfd_entries.Add($entry)
            }

            $br.BaseStream.Position += [int64] (0x110 * ($this.pfd_hash_table.num_reserved - $this.pfd_hash_table.num_used))

            $this.pfd_signature_table = [PFDEntrySignatureTable]::new()
            $this.pfd_signature_table.hashes = [System.Collections.Generic.List[byte[]]]::new()

            for([uint64] $i = 0; $i -lt $this.pfd_hash_table.capacity; $i++) {
                $this.pfd_signature_table.hashes.Add($br.ReadBytes(20))
            }
        }
        finally {
            $br.Dispose()
        }
    }

    hidden static [byte[]] GenerateHashKeyForSecureFileID([string] $secFileId) {
        if($secFileId.Length -ne 32) {
            throw "Invalid secure file id length: $($secFileId.Length)"
        }

        $secureFileId = [byte[]]::new(16)
        for($i = 0; $i -lt 16; $i++) {
            $secureFileId[$i] = [Convert]::ToByte($secFileId.Substring($i * 2, 2), 16)
        }

        $key = [byte[]]::new(20)
        [Array]::Copy($secureFileId, 0, $key, 0, 16)

        $j = 0
        for($i = 0; $i -lt 20; $i++) {
            switch($i) {
                1 {
                    $key[$i] = 11
                    break
                }

                2 {
                    $key[$i] = 15
                    break
                }

                5 {
                    $key[$i] = 14
                    break
                }

                8 {
                    $key[$i] = 10
                    break
                }

                default {
                    $key[$i] = $secureFileId[$j]
                    $j++
                }
            }
        }

        return $key
    }

    hidden [byte[]] GetEntryKey([PFDEntry] $entry) {
        return [PS3Crypto]::DecryptWithPortability($this.hash_secure_file_id, $entry.key)
    }

    [void] DecryptAllFiles() {
        foreach($entry in $this.pfd_entries) {
            if([string]::Equals($entry.file_name, "PARAM.SFO", [StringComparison]::OrdinalIgnoreCase)) { continue }

            $filepath = [System.IO.Path]::Combine($this.root, $entry.file_name)
            if([System.IO.File]::Exists($filepath)) {
                $this.DecryptFile($filepath, $entry)
            }
        }
    }

    hidden [void] DecryptFile([string] $filepath, [PFDEntry] $entry) {
        $data = [System.IO.File]::ReadAllBytes($filepath)
        $key = $this.GetEntryKey($entry)
        $decData = [PS3Crypto]::Decrypt($key, $data)
        [System.IO.File]::WriteAllBytes($filepath, $decData)
    }

    hidden [void] EncryptAllFiles() {
        foreach($entry in $this.pfd_entries) {
            if([string]::Equals($entry.file_name, "PARAM.SFO", [StringComparison]::OrdinalIgnoreCase)) { continue }

            $filepath = [System.IO.Path]::Combine($this.root, $entry.file_name)
            if([System.IO.File]::Exists($filepath)) {
                $this.EncryptFile($filepath, $entry)
            }
        }
    }

    hidden [void] EncryptFile([string] $filepath, [PFDEntry] $entry) {
        $data = [System.IO.File]::ReadAllBytes($filepath)
        $key = $this.GetEntryKey($entry)
        $encData = [PS3Crypto]::Encrypt($key, $data)
        [System.IO.File]::WriteAllBytes($filepath, $encData)
    }

    hidden [void] UpdatePFDEntries() {
        foreach($entry in $this.pfd_entries) {
            if([string]::Equals($entry.file_name, "PARAM.SFO", [StringComparison]::OrdinalIgnoreCase)) { continue }

            $filepath = [System.IO.Path]::Combine($this.root, $entry.file_name)
            if([System.IO.File]::Exists($filepath)) {
                $entry.file_size = [uint64] [System.IO.FileInfo]::new($filepath).Length
                $entry.file_hashes[0] = [PS3Crypto]::GetHMACSHA1($filepath, $this.hash_secure_file_id)
            }
        }
    }

    hidden [void] UpdatePFDSignature() {
        $this.pfd_signature.bottom_hash = [PS3Crypto]::GetHMACSHA1($this.real_key, $this.pfd_signature_table.Buffer())
        $this.pfd_signature.top_hash = [PS3Crypto]::GetHMACSHA1($this.real_key, $this.pfd_hash_table.Buffer())
    }

    hidden [uint64] CalculateSignatureTableEntryIndex([string] $name) {
        [uint64] $hash = 0

        for($i = 0; $i -lt $name.Length; $i++) {
            $hash = [uint64] ((($hash -shl 5) - $hash + [byte] [char] $name[$i]))
        }

        return $hash % $this.pfd_hash_table.capacity
    }

    hidden [void] UpdatePFDEntrySignatureTable() {
        foreach($entry in $this.pfd_entries) {
            $signIndex = [int] $this.CalculateSignatureTableEntryIndex($entry.file_name)
            $pfdIndex = $this.pfd_hash_table.entries[$signIndex]
            $sha1 = [System.Security.Cryptography.HMACSHA1]::new($this.real_key)
            $hashdata = [System.Collections.Generic.List[byte]]::new()

            try {
                while($pfdIndex -lt $this.pfd_hash_table.num_reserved) {
                    if($pfdIndex -ge $this.pfd_entries.Count) {
                        throw "Invalid PFD entry index: $pfdIndex"
                    }

                    $ent = $this.pfd_entries[[int] $pfdIndex]
                    $buffer = $ent.BufferForHash()
                    $hashdata.AddRange([byte[]] $buffer)
                    $pfdIndex = $ent.addition_entry
                }

                $this.pfd_signature_table.hashes[$signIndex] = $sha1.ComputeHash($hashdata.ToArray())
            }
            finally {
                $sha1.Dispose()
            }
        }
    }

    [void] Rebuild() {
        $this.EncryptAllFiles()
        $this.UpdatePFDEntries()
        $this.UpdatePFDEntrySignatureTable()
        $this.UpdatePFDSignature()
        $this.Write()
    }

    hidden [void] Write() {
        $ms = [System.IO.MemoryStream]::new()
        $bw = [System.IO.BinaryWriter]::new($ms)

        try {
            $bw.Write([PS3Crypto]::SwapByteOrder($this.pfd_header.magic))
            $bw.Write([PS3Crypto]::SwapByteOrder($this.pfd_header.version))
            $bw.Write($this.pfd_header_iv)

            $buffer = [PS3Crypto]::EncryptWithPortability($this.pfd_header_iv, $this.pfd_signature.Buffer())
            $bw.Write($buffer)

            $bw.Write($this.pfd_hash_table.Buffer())
            foreach($entry in $this.pfd_entries) {
                $bw.Write($entry.Buffer())
            }

            $emptySize = 0x110 * ($this.pfd_hash_table.num_reserved - $this.pfd_hash_table.num_used)
            if($emptySize -gt 0) {
                $buffer = [byte[]]::new([int] $emptySize)
                $bw.Write($buffer)
            }

            $bw.Write($this.pfd_signature_table.Buffer())

            $remaining = 0x8000 - $ms.Length
            if($remaining -gt 0) {
                $buffer = [byte[]]::new([int] $remaining)
                $bw.Write($buffer)
            }

            $path = [System.IO.Path]::Combine($this.root, "PARAM.PFD")
            [System.IO.File]::WriteAllBytes($path, $ms.ToArray())
        }
        finally {
            $bw.Dispose()
            $ms.Dispose()
        }
    }
}