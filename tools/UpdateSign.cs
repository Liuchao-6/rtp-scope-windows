using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

// Keep the signing key in the publisher's Windows user key store. Only the
// verification key belongs in source control or in the portable application.
internal static class UpdateSign {
    static int Main(string[] args) {
        bool init = args.Length == 1 && args[0] == "init";
        const string pin = "launcher/update-public.xml";
        if (init && File.Exists(pin)) throw new IOException("A public key is already pinned.");
        var config = new CspParameters(24) {
            KeyContainerName = "Liuchao-6.ChaogeHuatan.Windows.Updates.1",
            Flags = CspProviderFlags.NoPrompt | (init ? CspProviderFlags.UseNonExportableKey : CspProviderFlags.UseExistingKey)
        };
        try {
            using (var key = new RSACryptoServiceProvider(3072, config)) {
                string xml = key.ToXmlString(false);
                if (init) {
                    File.WriteAllText(pin, xml, new UTF8Encoding(false));
                    return 0;
                }
                if (File.ReadAllText(pin).Trim() != xml) throw new CryptographicException();
                if (args.Length == 1 && args[0] == "available") return 0;
                if (args.Length != 1 || Path.GetFileName(args[0]) != "update.json") return 2;
                byte[] data = File.ReadAllBytes(args[0]);
                byte[] signature = key.SignData(data, "SHA256");
                if (!key.VerifyData(data, "SHA256", signature)) throw new CryptographicException();
                File.WriteAllBytes(args[0] + ".sig", signature);
                return 0;
            }
        } catch (CryptographicException) {
            Console.Error.WriteLine("Matching Windows signing key unavailable.");
            return 1;
        }
    }
}
