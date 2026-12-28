# Run with Windows PowerShell 5.1 and .NET Framework 4.8 installed.
# Packs the binary manifest and DEX, signs with a new ephemeral key, then
# checks the signature and archive. Uninstall previous builds before reinstalling.
# https://source.android.com/docs/security/features/apksigning/v2
param([switch]$SelfTest, [switch]$VerifyOnly)
$ErrorActionPreference = 'Stop'
if (-not ('LocalPovPackage' -as [type])) {
Add-Type -ReferencedAssemblies 'System.Core','System.IO.Compression' -TypeDefinition @'
using System;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class LocalPovPackage {
    const int Algorithm = 0x0103, V2 = 0x7109871a;
    static readonly byte[] Magic = Encoding.ASCII.GetBytes("APK Sig Block 42");
    static readonly string[] Names = { "AndroidManifest.xml", "classes.dex" };
    static byte[] Join(params byte[][] parts) {
        using (var buf = new MemoryStream()) {
            foreach (var part in parts) buf.Write(part, 0, part.Length);
            return buf.ToArray();
        }
    }
    static byte[] Slice(byte[] buf, int start, int length) {
        var res = new byte[length];
        Buffer.BlockCopy(buf, start, res, 0, length);
        return res;
    }
    static byte[] Int(int n) { return BitConverter.GetBytes(n); }
    static byte[] Long(long n) { return BitConverter.GetBytes(n); }
    static byte[] Prefix(byte[] b) { return Join(Int(b.Length), b); }
    static void Check(bool test, string msg) {
        if (!test) throw new InvalidDataException(msg);
    }
    static byte[] Archive(byte[][] input) {
        using (var buf = new MemoryStream()) {
            using (var zip = new ZipArchive(buf, ZipArchiveMode.Create, true)) {
                for (int i=0; i<Names.Length; i++) {
                    var entry = zip.CreateEntry(Names[i],CompressionLevel.Optimal);
                    using (var dest = entry.Open()) dest.Write(input[i],0,input[i].Length);
                }
            }
            return buf.ToArray();
        }
    }
    static byte[] Digest(params byte[][] sections) {
        int count = 0;
        using (var hashes = new MemoryStream())
        using (var sha = SHA256.Create()) {
            foreach (var buf in sections) {
                for (int off=0; off<buf.Length; off+=1048576) {
                    int n = Math.Min(buf.Length-off,1048576);
                    var chunk = Join(new byte[]{0xa5},Int(n),Slice(buf,off,n));
                    var h = sha.ComputeHash(chunk);
                    hashes.Write(h,0,h.Length);
                    count++;
                }
            }
            return sha.ComputeHash(Join(new byte[]{0x5a},Int(count),hashes.ToArray()));
        }
    }
    static byte[] Der(int tag, byte[] data) {
        int n=data.Length;
        Check(n>255 && n<65536, "Unexpected RSA key length");
        return Join(new byte[]{(byte)tag,0x82,(byte)(n>>8),(byte)n},data);
    }
    static byte[] PublicInfo(X509Certificate2 certificate) {
        // DER AlgorithmIdentifier rsaEncryption (1.2.840.113549.1.1.1) and NULL
        byte[] alg = {0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00};
        var key = Der(3,Join(new byte[]{0},certificate.GetPublicKey()));
        var info = Der(0x30,Join(alg,key));
        Check(BitConverter.ToString(certificate.RawData).Contains(BitConverter.ToString(info)), "SPKI mismatch");
        return info;
    }
    static byte[] Block(byte[] digest) {
        using (var key = new RSACng(2048)) {
            var req = new CertificateRequest("CN=Local POV",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            using (var cert = req.CreateSelfSigned(new DateTimeOffset(2020,1,1,0,0,0,TimeSpan.Zero),
                                                  DateTimeOffset.UtcNow.AddYears(30))) {
                var digests = Prefix(Prefix(Join(Int(Algorithm),Prefix(digest))));
                var signed = Join(digests,Prefix(Prefix(cert.RawData)),Int(0));
                var sig = key.SignData(signed,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
                var signatures = Prefix(Prefix(Join(Int(Algorithm),Prefix(sig))));
                var signer = Join(Prefix(signed),signatures,Prefix(PublicInfo(cert)));
                var pair = Join(Int(V2),Prefix(Prefix(signer)));
                var size = Long(8 + pair.Length + 8 + Magic.Length);
                return Join(size,Long(pair.Length),pair,size,Magic);
            }
        }
    }
    static byte[] Build(byte[][] input) {
        var zip = Archive(input);
        int end = zip.Length - 22;
        int cd = BitConverter.ToInt32(zip,end+16);
        var data = Slice(zip,0,cd);
        var directory = Slice(zip,cd,end-cd);
        var footer = Slice(zip,end,22);
        var signing = Block(Digest(data,directory,footer));
        Int(cd+signing.Length).CopyTo(footer,16);
        return Join(data,signing,directory,footer);
    }
    // Reader for our one-signer, one-signature APKs.
    static BinaryReader Reader(byte[] b) { return new BinaryReader(new MemoryStream(b)); }
    static byte[] Field(BinaryReader r) {
        int n = r.ReadInt32();
        Check(n>=0 && n<=r.BaseStream.Length-r.BaseStream.Position, "Invalid length");
        return r.ReadBytes(n);
    }
    static void End(BinaryReader r) {
        Check(r.BaseStream.Position==r.BaseStream.Length,"Unexpected trailing data");
    }
    static byte[] Single(BinaryReader r) {
        var list = Reader(Field(r));
        var first = Field(list);
        End(list);
        return first;
    }
    static byte[] Record(BinaryReader r) {
        var record = Reader(Single(r));
        Check(record.ReadInt32()==Algorithm,"Wrong algorithm");
        var blob = Field(record);
        End(record);
        return blob;
    }
    static void Verify(byte[] apk, byte[][] input) {
        int end = apk.Length-22;
        Check(BitConverter.ToInt32(apk,end)==0x06054b50 && BitConverter.ToUInt16(apk,end+20)==0,"ZIP footer");
        int cd = BitConverter.ToInt32(apk,end+16);
        Check(cd+BitConverter.ToInt32(apk,end+12)==end && BitConverter.ToInt32(apk,cd)==0x02014b50,"ZIP directory");
        Check(Slice(apk,cd-16,16).SequenceEqual(Magic),"Signature block magic");
        long size = BitConverter.ToInt64(apk,cd-24);
        int start = checked((int)(cd-8-size));
        Check(BitConverter.ToInt64(apk,start)==size && BitConverter.ToInt64(apk,start+8)==size-32,"Block sizes");
        var pair = Reader(Slice(apk,start+16,cd-24-start-16));
        Check(pair.ReadInt32()==V2,"Missing v2 signature");
        var signer = Reader(Single(pair));
        End(pair);
        var signed = Field(signer);
        var sig = Record(signer);
        var spki = Field(signer);
        End(signer);
        var payload = Reader(signed);
        var expected = Record(payload);
        using (var cert = new X509Certificate2(Single(payload)))
        using (var rsa = cert.GetRSAPublicKey()) {
            Check(PublicInfo(cert).SequenceEqual(spki),"Key does not match certificate");
            Check(rsa.VerifyData(signed,sig,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1),"RSA signature");
        }
        Check(Field(payload).Length==0,"Unexpected attributes");
        End(payload);
        var footer = Slice(apk,end,22);
        Int(start).CopyTo(footer,16);
        Check(expected.SequenceEqual(Digest(Slice(apk,0,start),Slice(apk,cd,end-cd),footer)),"APK content digest");
        using (var zip = new ZipArchive(new MemoryStream(apk), ZipArchiveMode.Read)) {
            Check(zip.Entries.Count==Names.Length,"ZIP file count");
            for (int i=0; i<Names.Length; i++) {
                using (var stream = zip.GetEntry(Names[i]).Open())
                using (var buf = new MemoryStream()) {
                    stream.CopyTo(buf);
                    Check(buf.ToArray().SequenceEqual(input[i]),"ZIP content mismatch for "+Names[i]);
                }
            }
        }
    }
    public static void Test() {
        byte[][] input = {Encoding.ASCII.GetBytes("placeholder"),new byte[1200000]};
        new Random(42).NextBytes(input[1]);
        var apk = Build(input);
        Verify(apk,input);
        apk[64] ^= 1;
        try { Verify(apk,input); }
        catch (InvalidDataException ex) {
            if (ex.Message=="APK content digest") return;
            throw;
        }
        throw new Exception("Changed package passed verification");
    }
    public static void Pack(string root, bool verifyOnly) {
        var files = Names.Select(n=>File.ReadAllBytes(Path.Combine(root,n))).ToArray();
        Check(BitConverter.ToInt32(files[0],0)==0x00080003,"Expected a binary AndroidManifest.xml");
        Check(BitConverter.ToInt32(files[1],0)==0x0a786564,"Expected a classes.dex file");
        string path = Path.Combine(root,"LocalPOV.apk");
        if (!verifyOnly) {
            var apk = Build(files);
            Verify(apk,files);
            File.WriteAllBytes(path,apk);
        }
        Verify(File.ReadAllBytes(path),files);
    }
}
'@
}
if ($SelfTest) {
    [LocalPovPackage]::Test()
    Write-Output 'APK v2 self-test passed. Modified bytes detected.'
} else {
    [LocalPovPackage]::Pack($PSScriptRoot, $VerifyOnly.IsPresent)
    Write-Output 'Verified LocalPOV.apk ZIP contents, APK v2 digest, certificate public key and RSA signature.'
    Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $PSScriptRoot 'LocalPOV.apk')
}
