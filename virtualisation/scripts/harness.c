/*
 * harness.c - minimales Coverage-Harness fuer kvr (WinAFL / DynamoRIO drcov).
 *
 * Schickt genau EIN DeviceIoControl mit dem Inhalt einer Eingabedatei an den
 * Zieltreiber. Unter DynamoRIOs drcov faellt pro Lauf eine *.log mit den
 * durchlaufenen Basic-Blocks an; kvr liest die ueber `coverage_backend: winafl`
 * ein (siehe src/kvr/targets/_winafl.py, winafl-harness.md).
 *
 * NUR in einer isolierten Wegwerf-VM gegen den ABSICHTLICH verwundbaren Treiber
 * laufen lassen - nie auf einem produktiven oder dem Host-Kernel.
 *
 * Aufruf:   harness.exe <input-file>
 * drcov:    drrun.exe -t drcov -logdir C:\cov -- harness.exe C:\cur\input.bin
 * WinAFL:   afl-fuzz.exe ... -target_module harness.exe -target_method fuzz \
 *                            -nargs 1 -- harness.exe @@
 *
 * Konfiguration (Compile-Defines, per /D ueberschreibbar; zur Laufzeit via
 * Umgebung HARNESS_DEVICE / HARNESS_IOCTL):
 *   HARNESS_DEVICE   Geraete-Symlink, Default \\.\HackSysExtremeVulnerableDriver
 *   HARNESS_IOCTL    CTL_CODE, Default 0x222003 (HEVD StackOverflow)
 *   HARNESS_OUTLEN   Groesse des Ausgabepuffers, Default 512
 *
 * Portabilitaet: unter _WIN32 der echte Treiber-Pfad (CreateFileA/
 * DeviceIoControl); sonst ein Dry-Run, der nur meldet, was gesendet wuerde -
 * damit sich Argument-/Datei-Handling ohne Windows bauen und testen laesst.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef HARNESS_DEVICE
#define HARNESS_DEVICE "\\\\.\\HackSysExtremeVulnerableDriver"
#endif
#ifndef HARNESS_IOCTL
#define HARNESS_IOCTL 0x222003u
#endif
#ifndef HARNESS_OUTLEN
#define HARNESS_OUTLEN 512
#endif

/* Datei komplett in einen frisch belegten Puffer lesen. Gibt NULL bei Fehler;
 * *out_len erhaelt die Laenge. Ein leerer Puffer (Laenge 0) ist gueltig. */
static unsigned char *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    unsigned char *buf = (unsigned char *)malloc((size_t)n + 1u);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t got = fread(buf, 1u, (size_t)n, f);
    fclose(f);
    *out_len = got;
    return buf;
}

/* Laufzeit-Override fuer den CTL_CODE aus der Umgebung (HARNESS_IOCTL). */
static unsigned long current_ioctl(void) {
    const char *env = getenv("HARNESS_IOCTL");
    if (env && *env) {
        return strtoul(env, NULL, 0); /* "0x..." oder dezimal */
    }
    return (unsigned long)(HARNESS_IOCTL);
}

/* Laufzeit-Override fuer den Geraete-Symlink aus der Umgebung. */
static const char *current_device(void) {
    const char *env = getenv("HARNESS_DEVICE");
    return (env && *env) ? env : HARNESS_DEVICE;
}

#ifdef _WIN32
#include <windows.h>

/* Der eine Testfall: Geraet oeffnen, ein DeviceIoControl, schliessen.
 * noinline + benannt, damit WinAFL es als -target_method ansteuern kann. */
__declspec(noinline) int fuzz(const char *path) {
    size_t len = 0;
    unsigned char *buf = read_all(path, &len);
    if (!buf) {
        return 0; /* fehlende Eingabe ist kein Crash */
    }

    HANDLE h = CreateFileA(current_device(), GENERIC_READ | GENERIC_WRITE,
                           0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        free(buf);
        return 0; /* Treiber nicht geladen - kein Crash des Harness */
    }

    unsigned char out[HARNESS_OUTLEN];
    DWORD returned = 0;
    DeviceIoControl(h, (DWORD)current_ioctl(),
                    buf, (DWORD)len, out, (DWORD)sizeof(out), &returned, NULL);

    CloseHandle(h);
    free(buf);
    return 0;
}
#else
/* Nicht-Windows: Dry-Run. Baut/laeuft lokal (gcc) zum Testen von Argument- und
 * Datei-Handling; sendet nichts an einen Treiber. */
int fuzz(const char *path) {
    size_t len = 0;
    unsigned char *buf = read_all(path, &len);
    if (!buf) {
        fprintf(stderr, "[dry-run] Eingabe nicht lesbar: %s\n", path);
        return 0;
    }
    fprintf(stderr, "[dry-run] device=%s ioctl=0x%lx len=%zu (kein Windows)\n",
            current_device(), current_ioctl(), len);
    free(buf);
    return 0;
}
#endif

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: harness.exe <input-file>\n");
        return 2;
    }
    return fuzz(argv[1]);
}
