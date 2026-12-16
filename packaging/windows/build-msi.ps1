<#
Builds TrustOrbitAgent-<version>-x64.msi and TrustOrbitAgent-<version>-arm64.msi on Windows.

Inputs, from the environment:
  VERSION      the agent version, such as 0.1.0
  API_ORIGIN   the API origin of the region, such as https://api.example.test
  APP_ORIGIN   the web app origin of the region

It needs Go and WiX 5 (the .NET tool `wix`) on the PATH.

This is the test build of D611. It makes a one-time code-signing certificate, signs both binaries
and both packages with it, writes its public part to dist\, and deletes its key. The signer rule of
the service names that test identity. A test laptop trusts the certificate as a root of the machine,
or the service refuses the user part. The OV signing of D501 replaces this from the first customer
release.

The packages and the certificate land in dist\.
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

foreach ($name in 'VERSION', 'API_ORIGIN', 'APP_ORIGIN') {
	if (-not [Environment]::GetEnvironmentVariable($name)) { throw "set $name" }
}
$version = $env:VERSION
# Windows Installer takes three numbers: major and minor up to 255, build up to 65535.
if ($version -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,5})$' -or [int]$Matches[1] -gt 255 -or [int]$Matches[2] -gt 255 -or [int]$Matches[3] -gt 65535) {
	throw 'VERSION must be three numbers, such as 0.1.0'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dist = Join-Path $root 'dist'
$work = Join-Path ([IO.Path]::GetTempPath()) ("trustorbit-msi-" + [Guid]::NewGuid())
$module = 'github.com/kloudmate/trustorbit-device-agent'
$testName = 'TrustOrbit Agent Test'
$userSigner = "subject=$testName;issuer=$testName"

New-Item -ItemType Directory -Force -Path $dist | Out-Null
New-Item -ItemType Directory -Path $work | Out-Null
$cert = $null
$goEnv = @{}
foreach ($name in 'CGO_ENABLED', 'GOOS', 'GOARCH') { $goEnv[$name] = [Environment]::GetEnvironmentVariable($name) }
try {
	$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$testName" -CertStoreLocation Cert:\CurrentUser\My `
		-KeyExportPolicy NonExportable -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(1)

	function Set-TestSignature([string]$path) {
		Set-AuthenticodeSignature -FilePath $path -Certificate $cert -HashAlgorithm SHA256 | Out-Null
		$signature = Get-AuthenticodeSignature -FilePath $path
		if ($null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
			throw "$(Split-Path -Leaf $path) is not signed with the test certificate"
		}
	}

	$ldflags = "-s -w -X '$module/internal/report.AgentVersion=$version' " +
		"-X '$module/internal/region.usAPIOrigin=$($env:API_ORIGIN)' " +
		"-X '$module/internal/region.usAppOrigin=$($env:APP_ORIGIN)' " +
		"-X '$module/internal/channel.userPartSigner=$userSigner'"

	$env:CGO_ENABLED = '0'
	$env:GOOS = 'windows'
	foreach ($platform in @(@{ go = 'amd64'; wix = 'x64' }, @{ go = 'arm64'; wix = 'arm64' })) {
		$bin = Join-Path $work $platform.go
		New-Item -ItemType Directory -Path $bin | Out-Null
		$env:GOARCH = $platform.go
		Push-Location $root
		try {
			# The user part is a GUI program, so the Run key opens no console window.
			go build -trimpath -ldflags "$ldflags -H windowsgui" -o (Join-Path $bin 'agent.exe') ./cmd/agent
			if ($LASTEXITCODE -ne 0) { throw "go build of agent for $($platform.go) failed" }
			go build -trimpath -ldflags $ldflags -o (Join-Path $bin 'agentd.exe') ./cmd/agentd
			if ($LASTEXITCODE -ne 0) { throw "go build of agentd for $($platform.go) failed" }
		} finally {
			Pop-Location
		}
		Set-TestSignature (Join-Path $bin 'agent.exe')
		Set-TestSignature (Join-Path $bin 'agentd.exe')

		$msi = Join-Path $dist "TrustOrbitAgent-$version-$($platform.wix).msi"
		wix build -arch $platform.wix -d "Version=$version" -d "BinDir=$bin" -o $msi (Join-Path $PSScriptRoot 'agent.wxs')
		if ($LASTEXITCODE -ne 0) { throw "wix build for $($platform.wix) failed" }
		Remove-Item -Force -ErrorAction SilentlyContinue ([IO.Path]::ChangeExtension($msi, '.wixpdb'))
		Set-TestSignature $msi
		Write-Output $msi
	}

	$cer = Join-Path $dist "TrustOrbitAgent-$version-test-certificate.cer"
	Export-Certificate -Cert $cert -FilePath $cer -Type CERT | Out-Null
	Write-Output $cer
} finally {
	if ($null -ne $cert) {
		Remove-Item -Path "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
	}
	Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $work
	foreach ($name in $goEnv.Keys) { [Environment]::SetEnvironmentVariable($name, $goEnv[$name]) }
}
