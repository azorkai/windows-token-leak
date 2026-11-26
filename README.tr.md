# Windows 11 çekirdek Token sızıntısı

Çok sayıda konsol süreci başlatan Windows 11 makinelerde (derleme araçları, CI, Git Bash,
kod ajanları) çekirdeğin sayfalanabilir havuzu `Toke` etiketiyle gigabaytlarca büyüyebilir.
Hiçbir süreç bu belleğin sahibi görünmez ve yeniden başlatmaya kadar geri gelmez.

- **Neden:** `win32kfull.sys` içindeki `_CheckAllowForeground` bir token referansı alıyor ve bırakmıyor.
- **Başlangıç:** 10.0.26100.8328 (KB5083631, 30.04.2026).
- **Düzeltme:** 10.0.26100.10075 (KB5132057, isteğe bağlı önizleme, 19.11.2026).
- **Doğrulama:** ikili dosyalar sökülerek ve makine kodu emülatörde çalıştırılarak
  (`analysis/emulate.py`) yapıldı: 9974 token satırına ulaşan her çağrıda bir referans geride bırakıyor, 10075 bırakmıyor.
  Düzeltilmiş sürüm canlı bir sistemde henüz denenmedi.

## Kontrol

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\Get-TokenLeak.ps1 -WatchSeconds 60
```

## Çözüm

1. KB5132057'yi ya da daha yeni bir toplu güncellemeyi kur.
2. **Yeniden başlat** ("Kapat" değil).
3. Kontrol betiğini tekrar çalıştır.

Güncelleyemiyorsan `tools\Apply-Workaround.cmd` dosyasına çift tıkla. Ayrıntı, yan etkiler ve
doğrulanmamış noktalar [README.md](README.md) içinde.
