using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Diagnostics;

class Program
{
    static void Main()
    {
        // Displays a simple menu of cryptographic operations.
        Console.WriteLine("Secure Crypto App");
        Console.WriteLine("1. SHA-256 Hash (String)");
        Console.WriteLine("2. SHA-256 Hash (File)");
        Console.WriteLine("3. Caesar Cipher (Encrypt)");
        Console.WriteLine("4. Caesar Cipher (Decrypt)");
        Console.WriteLine("5. Digital Signature (Sign)");
        Console.WriteLine("6. Digital Signature (Verify)");
        Console.Write("Choose an option: ");
        var choice = Console.ReadLine();

        // Routes the user's choice to the corresponding feature.
        switch (choice)
        {
            case "1":
                // Reads a string from the console and output its SHA-256 hash.
                Console.Write("Enter string: ");
                var input = Console.ReadLine();
                Console.WriteLine("Hash: " + CryptoUtils.ComputeSHA256(input));
                break;
            case "2":
                // Reads a file path and output the SHA-256 hash of the file contents.
                Console.Write("Enter file path: ");
                var path = Console.ReadLine();
                Console.WriteLine("Hash: " + CryptoUtils.ComputeSHA256FromFile(path));
                break;
            case "3":
                // Encrypts text using a Caesar cipher with the provided shift.
                Console.Write("Enter text: ");
                var plain = Console.ReadLine();
                Console.Write("Enter shift: ");
                var shift = int.Parse(Console.ReadLine());
                Console.WriteLine("Encrypted: " + CryptoUtils.CaesarEncrypt(plain, shift));
                break;
            case "4":
                // Decrypts text that was encrypted with a Caesar cipher using the same shift.
                Console.Write("Enter text: ");
                var cipher = Console.ReadLine();
                Console.Write("Enter shift: ");
                var dShift = int.Parse(Console.ReadLine()); // NOTE: assumes valid integer input
                Console.WriteLine("Decrypted: " + CryptoUtils.CaesarDecrypt(cipher, dShift));
                break;
            case "5":
                // Creates a digital signature for a file using OpenSSL and a local private key.
                Console.Write("Enter file to sign: ");
                var fileToSign = Console.ReadLine();
                CryptoUtils.SignFile(fileToSign);
                break;
            case "6":
                // Verifies a file's digital signature using OpenSSL and local public key.
                Console.Write("Enter file to verify: ");
                var fileToVerify = Console.ReadLine();
                CryptoUtils.VerifySignature(fileToVerify);
                break;
            default:
                // Handles invalid menu input.
                Console.WriteLine("Invalid option.");
                break;
        }
    }
}







public static class CryptoUtils
{
    /// <summary>
    /// Computes the SHA-256 hash of a UTF-8 string and returns it as a lowercase hex string.
    /// </summary>
    public static string ComputeSHA256(string input)
    {
        // Create a SHA256 instance and hash the UTF-8 bytes of the input.
        using var sha256 = SHA256.Create();
        var bytes = Encoding.UTF8.GetBytes(input);
        var hash = sha256.ComputeHash(bytes);

        // Convert bytes to hex (e.g., "a3f5...") without dashes.
        return BitConverter.ToString(hash).Replace("-", "").ToLower();
    }

    /// <summary>
    /// Computes the SHA-256 hash of a file's contents and returns it as a lowercase hex string.
    /// </summary>
    public static string ComputeSHA256FromFile(string filePath)
    {
        // Open the file as a stream and hash the bytes directly from disk.
        using var sha256 = SHA256.Create();
        using var stream = File.OpenRead(filePath);
        var hash = sha256.ComputeHash(stream);

        // Convert bytes to hex (e.g., "a3f5...") without dashes.
        return BitConverter.ToString(hash).Replace("-", "").ToLower();
    }

    /// <summary>
    /// Encrypts text using a Caesar cipher by shifting alphabetic characters by 'shift'.
    /// Non-letters are preserved. Case is preserved.
    /// </summary>
    public static string CaesarEncrypt(string text, int shift)
    {
        var result = new StringBuilder();

        foreach (char c in text)
        {
            if (char.IsLetter(c))
            {
                // Choose alphabet base depending on letter case (A or a).
                char baseChar = char.IsUpper(c) ? 'A' : 'a';

                // Shift within 0..25, wrap via modulo, then convert back to a character.
                // NOTE: Negative shifts can yield negative modulo results in C#. Inputs are assumed 0..25.
                result.Append((char)((c - baseChar + shift) % 26 + baseChar));
            }
            else
            {
                // Keep spaces, punctuation, digits unchanged.
                result.Append(c);
            }
        }

        return result.ToString();
    }

    /// <summary>
    /// Decrypts text by reversing the Caesar shift (uses 26 - shift to invert).
    /// </summary>
    public static string CaesarDecrypt(string text, int shift) =>
        // Decrypt by encrypting with the inverse shift.
        CaesarEncrypt(text, 26 - shift);

    /// <summary>
    /// Uses OpenSSL to sign a file with a private key (private.pem) and writes file.sig.
    /// </summary>
    /// <param name="filePath">Path to the file to sign.</param>
    public static void SignFile(string filePath)
    {
        // Signature will be saved as "<filePath>.sig".
        var signatureFile = filePath + ".sig";

        // Start an external OpenSSL process to create a SHA-256 signature with the given private key.
        var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "openssl",
                // Command: openssl dgst -sha256 -sign private.pem -out "<file.sig>" "<file>"
                Arguments = $"dgst -sha256 -sign private.pem -out \"{signatureFile}\" \"{filePath}\"",
                RedirectStandardOutput = true, // Capture stdout (OpenSSL messages).
                UseShellExecute = false,       // Required to redirect streams.
                CreateNoWindow = true          // Run without creating a new window.
            }
        };

        // Execute OpenSSL and wait until it finishes.
        process.Start();
        process.WaitForExit();

        // Inform the user where the signature was written.
        Console.WriteLine($"Signature saved to {signatureFile}");
    }

    /// <summary>
    /// Uses OpenSSL to verify a file's signature with a public key (public.pem).
    /// Prints OpenSSL's verification result.
    /// </summary>
    /// <param name="filePath">Path to the original file (expects "<filePath>.sig" alongside it).</param>
    public static void VerifySignature(string filePath)
    {
        // Signature is expected to be in a sibling file with .sig extension.
        var signatureFile = filePath + ".sig";

        // Start an external OpenSSL process to verify the signature against the file and public key.
        var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "openssl",
                // Command: openssl dgst -sha256 -verify public.pem -signature "<file.sig>" "<file>"
                Arguments = $"dgst -sha256 -verify public.pem -signature \"{signatureFile}\" \"{filePath}\"",
                RedirectStandardOutput = true, // Capture "Verified OK" / "Verification Failure".
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };

        // Execute OpenSSL, read its output, and wait for completion.
        process.Start();
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();

        // Print the verification result message from OpenSSL.
        Console.WriteLine(output);
    }
}
