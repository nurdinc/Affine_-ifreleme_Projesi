using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Foundation;
using Windows.Foundation.Collections;
using Windows.Storage.Pickers;

namespace AffineCipherApp_01
{
    public sealed partial class MainWindow : Window
    {
        #region AnaPencere
        public MainWindow()
        {
            // Pencere başlığı ve simgesi ayarlama
            InitializeComponent();
            var handlewindow = WinRT.Interop.WindowNative.GetWindowHandle(this);
            Microsoft.UI.WindowId windowId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(handlewindow);
            var appWindow = Microsoft.UI.Windowing.AppWindow.GetFromWindowId(windowId);
            appWindow.SetIcon("Assets\\app_icon.ico");
            appWindow.Title = "Affine Cipher - Şifreleme Aracı";
        }
        #endregion

        #region Dosya Seçme Butonu ve İçerik Okuma
        private async void BtnSelectFile_Click(object sender, RoutedEventArgs e)
        {
            var picker = new FileOpenPicker();
            //Ekran önüne dosya seçici menü açma
            var handlewindow = WinRT.Interop.WindowNative.GetWindowHandle(this);
            WinRT.Interop.InitializeWithWindow.Initialize(picker, handlewindow);

            picker.ViewMode = PickerViewMode.List;
            picker.SuggestedStartLocation = PickerLocationId.Desktop;
            //sadece .txt uzantılı dosyaların seçilmesine izin verme
            picker.FileTypeFilter.Add(".txt");

            var file = await picker.PickSingleFileAsync();
            //Dosya yolu yazdırıcı
            if (file != null)
            {
                TxtFilePath.Text = file.Path;

                string text = await Windows.Storage.FileIO.ReadTextAsync(file);
                TxtOriginalText.Text = text;
            }
        }
        #endregion

        #region Şifrele butonu
        private void BtnEncrypt_Click(object sender, RoutedEventArgs e)
        {
            string originalText = TxtOriginalText.Text;
            //Uyarı mesajı diyalogu
            if (string.IsNullOrEmpty(originalText))
            {
                ShowWarningDialog("Hatalı İşlem", "Şifreleme yapmadan önce 'Dosya Seç' butonundan bir metin belgesi yükle!");
                return;
            }
            //(Key) anahtar değerlerin alınımı
            int a = (int)NumA.Value;
            int b = (int)NumB.Value;

            // Aralarında asallık kontrolü (Öklid algoritması)
            if (ebob(a, 26) != 1)
            {
                ShowWarningDialog("Geçersiz Anahtar", "'a' parametresi 26 ile aralarında asal olmalıdır!\n\nGeçerli 'a' değerleri: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25");
                return;
            }

            string encryptedText = AffineEncrypt(originalText, a, b);
            TxtEncryptedText.Text = encryptedText;
        }
        #endregion

        #region Şifreleme algoritması (Encrypt)
        private string AffineEncrypt(string input, int a, int b)
        {
            string cipherText = "";

            foreach (char c in input)
            {
                if (char.IsLetter(c))
                {
                    char offset = char.IsUpper(c) ? 'A' : 'a';
                    int x = c - offset;
                    int encryptedCharIndex = ((a * x) + b) % 26;

                    if (encryptedCharIndex < 0)
                        encryptedCharIndex += 26;

                    cipherText += (char)(encryptedCharIndex + offset);
                }
                else
                {
                    cipherText += c;
                }
            }

            return cipherText;
        }
        #endregion

        #region ebob matemtatiksel fonksiyonu
        private int ebob(int a, int m)
        {
            while (a != 0 && m != 0)
            {
                if (a > m) a %= m;
                else m %= a;
            }
            return a | m;
        }
        #endregion

        #region Şifre çözme buton (Decrypt)
        private void BtnDecrypt_Click(object sender, RoutedEventArgs e)
        {
            string cipherText = TxtEncryptedText.Text;
            //uyarı mesajı diyalogu
            if (string.IsNullOrEmpty(cipherText))
            {
                ShowWarningDialog("Hatalı İşlem", "Deşifre edilecek şifreli bir metin bulunamadı. Önce şifreleme yapın.");
                return;
            }

           //Şifre kıran algoritmaya git
            var sonuc = CrackAffineCipher(cipherText);

            // Şifreli metnin frekans analiz raporunu oluştur
            string analysisReport = FreqA_reportprint(cipherText);

            //Herşeyi ekrana yazdır
            TxtDecryptedOutput.Text = $"{analysisReport}\n\n" +
                                      $"--- BULUNAN ANAHTARLAR ---\n" +
                                      $"a: {sonuc.A}, b: {sonuc.B}\n\n" +
                                      $"--- ÇÖZÜLEN METİN ---\n{sonuc.PlainText}";
        }
        #endregion

        #region Deşifre algoritması
        private string AffineDecrypt(string cipherText, int a, int b)
        {
         
            string plainText = "";
            int a_inv = ModInverse(a, 26);

            if (a_inv == -1) return "";
           
            foreach (char c in cipherText)
            {
                if (char.IsLetter(c))
                {
                    char offset = char.IsUpper(c) ? 'A' : 'a';
                    int y = c - offset;
                    int decryptedCharIndex = (a_inv * (y - b)) % 26;

                    if (decryptedCharIndex < 0)
                        decryptedCharIndex += 26;

                    plainText += (char)(decryptedCharIndex + offset);
                }
                else
                {
                    plainText += c;
                }
            }
            return plainText;
        }
        #endregion

        #region Modüler ters alma 
        private int ModInverse(int a, int m)
        {
            a = a % m;
            for (int x = 1; x < m; x++)
            {
                if ((a * x) % m == 1)
                    return x;
            }
            return -1;
        }
        #endregion

        #region (Brute Force) Şifre kırma algoritması ve Frekans analizi-yazdırma
        private (int A, int B, string PlainText) CrackAffineCipher(string cipherText)
        {
            int[] validA = { 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25 };

            int bestA = 1;
            int bestB = 0;
            double bestScore = double.MinValue;
            string bestText = "";

            foreach (int a in validA)
            {
                for (int b = 0; b < 26; b++)
                {
                    string decrypted = AffineDecrypt(cipherText, a, b);
                    double score = HarfDizimSkor(decrypted);

                    if (score > bestScore)
                    {
                        bestScore = score;
                        bestA = a;
                        bestB = b;
                        bestText = decrypted;
                    }
                }
            }

            return (bestA, bestB, bestText);
        }
        //frekans puanlama sistem
        private double HarfDizimSkor(string text)
        {
            double score = 0;
            string upperText = text.ToUpper();

            foreach (char c in upperText)
            {
                switch (c)
                {
                    case 'E': score += 12.02; break;
                    case 'T': score += 9.10; break;
                    case 'A': score += 8.12; break;
                    case 'O': score += 7.68; break;
                    case 'I': score += 7.31; break;
                    case 'N': score += 6.95; break;
                    case 'S': score += 6.28; break;
                    case 'R': score += 6.02; break;
                    case 'H': score += 5.92; break;
                }
            }
            return score;
        }
        private string FreqA_reportprint(string text)
        {
            var harfsayisi = new System.Collections.Generic.Dictionary<char, int>();
            int totalharf = 0;

          //Harfleri yükselterek say toplam olarak 
            foreach (char c in text.ToUpper())
            {
                if (char.IsLetter(c))
                {
                    if (!harfsayisi.ContainsKey(c))
                        harfsayisi[c] = 0;
                    harfsayisi[c]++;
                    totalharf++;
                }
            }
           
            if (totalharf == 0) return "Harf bulunamadı.";

            //Harfleri sıralama kullanım sıklığına göre 
            var sıralanmışharfler = System.Linq.Enumerable.OrderByDescending(harfsayisi, x => x.Value).ToList();

            System.Text.StringBuilder satır = new System.Text.StringBuilder();
            satır.AppendLine("--- HARF FREKANS ANALİZİ ---");
            satır.AppendLine($"Toplam harf: {totalharf}");
            satır.AppendLine("Harf  Adet  Yüzde      Bar");
            satır.AppendLine("--------------------------------------------------");

            foreach (var item in sıralanmışharfler)
            {
                double yüzde = (double)item.Value / totalharf * 100;

                int barLength = (int)Math.Round(yüzde);
                if (barLength < 1 && item.Value > 0) barLength = 1;
                string bar = new string('█', barLength);

                //sütun hizalama
                satır.AppendLine($"{item.Key,-5} {item.Value,-5} {yüzde,4:F1}%      {bar}");
            }

            satır.AppendLine();
            satır.AppendLine("--- ANAHTAR UZAYI (KEY SPACE) ---");
            satır.AppendLine("Geçerli a değerleri (12 adet): 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25");
            satır.AppendLine("Geçerli b değerleri (26 adet): 0'dan 25'e kadar");
            satır.AppendLine("Toplam denenen anahtar: 312");
            return satır.ToString();
        }
        #endregion

        #region Uyarı mesajı Penceresi Diyaloğu
        private async void ShowWarningDialog(string title, string message)
        {
            ContentDialog dialog = new ContentDialog
            {
                Title = title,
                Content = message,
                CloseButtonText = "Tamam",
                XamlRoot = this.Content.XamlRoot
            };

            await dialog.ShowAsync();
        }
        #endregion
    }
}