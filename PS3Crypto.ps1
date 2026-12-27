class PS3Crypto {
    hidden static [byte[]] $syscon_manager_key = (0xD4, 0x13, 0xB8, 0x96, 0x63, 0xE1, 0xFE, 0x9F, 0x75, 0x14, 0x3D, 0x3B, 0xB4, 0x56, 0x52, 0x74)
    hidden static [byte[]] $keygen_key = (0x6B, 0x1A, 0xCE, 0xA2, 0x46, 0xB7, 0x45, 0xFD, 0x8F, 0x93, 0x76, 0x3B, 0x92, 0x05, 0x94, 0xCD, 0x53, 0x48, 0x3B, 0x82)

    static [uint64] SwapByteOrder([uint64] $value) {
        return (
            (($value -band 0xFF00000000000000L) -shr 56) -bor
            (($value -band 0x00FF000000000000L) -shr 40) -bor
            (($value -band 0x0000FF0000000000L) -shr 24) -bor
            (($value -band 0x000000FF00000000L) -shr 8) -bor
            (($value -band 0x00000000FF000000L) -shl 8) -bor
            (($value -band 0x0000000000FF0000L) -shl 24) -bor
            (($value -band 0x000000000000FF00L) -shl 40) -bor
            (($value -band 0x00000000000000FFL) -shl 56)
        )
    }

    static [byte[]] DecryptWithPortability([byte[]] $iv, [byte[]] $data) {
        [Array]::Resize([ref] $iv, 16)

        $aes = [System.Security.Cryptography.Aes]::Create()
        try {
            $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
            $aes.Padding = [System.Security.Cryptography.PaddingMode]::Zeros
            $aes.Key = [PS3Crypto]::syscon_manager_key
            $aes.IV = $iv
            $transform = $aes.CreateDecryptor()

            try {
                return $transform.TransformFinalBlock($data, 0, $data.Length)
            }
            finally {
                $transform.Dispose()
            }
        }
        finally {
            $aes.Dispose()
        }
    }

    static [byte[]] EncryptWithPortability([byte[]] $iv, [byte[]] $data) {
        [Array]::Resize([ref] $iv, 16)

        $aes = [System.Security.Cryptography.Aes]::Create()
        try {
            $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
            $aes.Padding = [System.Security.Cryptography.PaddingMode]::Zeros
            $aes.Key = [PS3Crypto]::syscon_manager_key
            $aes.IV = $iv
            $transform = $aes.CreateEncryptor()

            try {
                return $transform.TransformFinalBlock($data, 0, $data.Length)
            }
            finally {
                $transform.Dispose()
            }
        }
        finally {
            $aes.Dispose()
        }
    }

    static [byte[]] GetHMACSHA1([byte[]] $key, [byte[]] $data) {
        $hmac = [System.Security.Cryptography.HMACSHA1]::new($key)

        try {
            return $hmac.ComputeHash($data)
        }
        finally {
            $hmac.Dispose()
        }
    }

    static [byte[]] GetHMACSHA1([string] $path, [byte[]] $key) {
        $hmac = [System.Security.Cryptography.HMACSHA1]::new($key)
        $stream = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read)

        try {
            return $hmac.ComputeHash($stream)
        }
        finally {
            $stream.Dispose()
            $hmac.Dispose()
        }
    }

    static [byte[]] Decrypt([byte[]] $key, [byte[]] $data) {
        [Array]::Resize([ref] $key, 16)

        $aes1 = [System.Security.Cryptography.Aes]::Create()
        $aes2 = [System.Security.Cryptography.Aes]::Create()

        try {
            $aes1.Key = $key
            $aes1.BlockSize = 128
            $aes1.Mode = [System.Security.Cryptography.CipherMode]::ECB
            $aes1.Padding = [System.Security.Cryptography.PaddingMode]::Zeros

            $aes2.Key = $key
            $aes2.BlockSize = 128
            $aes2.Mode = [System.Security.Cryptography.CipherMode]::ECB
            $aes2.Padding = [System.Security.Cryptography.PaddingMode]::Zeros

            $encryptor = $aes1.CreateEncryptor()
            $decryptor = $aes2.CreateDecryptor()

            try {
                $blocks = [int] [Math]::Floor($data.Length / 16)
                $output = [byte[]]::new($data.Length)

                for($i = 0; $i -lt $blocks; $i++) {
                    $blockData = [byte[]]::new(16)
                    [Array]::Copy($data, $i * 16, $blockData, 0, 16)

                    $counterKey = [byte[]]::new(16)
                    $counterBytes = [BitConverter]::GetBytes([PS3Crypto]::SwapByteOrder([uint64] $i))
                    [Array]::Copy($counterBytes, 0, $counterKey, 0, 8)

                    $buffer = [byte[]]::new(16)
                    [void] $encryptor.TransformBlock($counterKey, 0, 16, $buffer, 0)
                    $counterKey = $buffer

                    $buffer = [byte[]]::new(16)
                    [void] $decryptor.TransformBlock($blockData, 0, 16, $buffer, 0)
                    $blockData = $buffer

                    for($j = 0; $j -lt 16; $j++) {
                        $blockData[$j] = $blockData[$j] -bxor $counterKey[$j]
                    }

                    [Array]::Copy($blockData, 0, $output, $i * 16, 16)
                }

                return $output
            }
            finally {
                $encryptor.Dispose()
                $decryptor.Dispose()
            }
        }
        finally {
            $aes1.Dispose()
            $aes2.Dispose()
        }
    }

    static [byte[]] Encrypt([byte[]] $key, [byte[]] $data) {
        [Array]::Resize([ref] $key, 16)

        $aes1 = [System.Security.Cryptography.Aes]::Create()
        $aes2 = [System.Security.Cryptography.Aes]::Create()

        try {
            $aes1.Key = $key
            $aes1.BlockSize = 128
            $aes1.Mode = [System.Security.Cryptography.CipherMode]::ECB
            $aes1.Padding = [System.Security.Cryptography.PaddingMode]::Zeros

            $aes2.Key = $key
            $aes2.BlockSize = 128
            $aes2.Mode = [System.Security.Cryptography.CipherMode]::ECB
            $aes2.Padding = [System.Security.Cryptography.PaddingMode]::Zeros

            $encryptor1 = $aes1.CreateEncryptor()
            $encryptor2 = $aes2.CreateEncryptor()

            try {
                $blocks = [int] [Math]::Floor($data.Length / 16)
                $output = [byte[]]::new($data.Length)

                for($i = 0; $i -lt $blocks; $i++) {
                    $blockData = [byte[]]::new(16)
                    [Array]::Copy($data, $i * 16, $blockData, 0, 16)

                    $counterKey = [byte[]]::new(16)
                    $counterBytes = [BitConverter]::GetBytes([PS3Crypto]::SwapByteOrder([uint64] $i))
                    [Array]::Copy($counterBytes, 0, $counterKey, 0, 8)

                    $buffer = [byte[]]::new(16)
                    [void] $encryptor1.TransformBlock($counterKey, 0, 16, $buffer, 0)
                    $counterKey = $buffer

                    for($j = 0; $j -lt 16; $j++) {
                        $blockData[$j] = $blockData[$j] -bxor $counterKey[$j]
                    }

                    $buffer = [byte[]]::new(16)
                    [void] $encryptor2.TransformBlock($blockData, 0, 16, $buffer, 0)
                    $blockData = $buffer
                    [Array]::Copy($blockData, 0, $output, $i * 16, 16)
                }

                return $output
            }
            finally {
                $encryptor1.Dispose()
                $encryptor2.Dispose()
            }
        }
        finally {
            $aes1.Dispose()
            $aes2.Dispose()
        }
    }
}