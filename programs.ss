using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace PCCheckRonny
{
    class Hallazgo
    {
        public string Modulo { get; set; } = "";
        public string NivelRiesgo { get; set; } = ""; // BAJO, MEDIO, ALTO, CRITICO
        public string Descripcion { get; set; } = "";
        public string Evidencia { get; set; } = "";
    }

    class Program
    {
        static List<Hallazgo> hallazgos = new List<Hallazgo>();

        // Palabras clave comunes de menús / inyectores / limpiadores (solo lectura)
        static readonly string[] PalabrasSospechosas = {
            "redengine", "eulen", "skript", "susano", "lumia", "tz", "hx",
            "loader", "injector", "spoofer", "cleaner", "bypass", "menu"
        };

        static void Main(string[] args)
        {
            Console.Title = "PC Check Ronny - Auditoría FiveM";
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine(@"
  ____   ____    ____ _               _      ____                        
 |  _ \ / ___|  / ___| |__   ___  ___| | __ |  _ \ ___  _ __  _ __  _   _ 
 | |_) | |     | |   | '_ \ / _ \/ __| |/ / | |_) / _ \| '_ \| '_ \| | | |
 |  __/| |___  | |___| | | |  __/ (__|   <  |  _ < (_) | | | | | | | |_| |
 |_|    \____|  \____|_| |_|\___|\___|_|\_\ |_| \_\___/|_| |_|_| |_|\__, |
                                                                    |___/ 
");
            Console.ResetColor();

            if (!EsAdministrador())
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("[!] AVISO: No estás ejecutando como Administrador.");
                Console.WriteLine("    Algunos chequeos (Event Logs, Prefetch) requieren permisos de Admin.\n");
                Console.ResetColor();
            }

            while (true)
            {
                Console.WriteLine("Selecciona una opción:");
                Console.WriteLine("  [1] Escaneo Normal (Procesos, rutas sospechosas y hashes)");
                Console.WriteLine("  [2] Escaneo Bypass / Forense (Prefetch, Event Logs borrados, Hosts)");
                Console.WriteLine("  [3] Escaneo Completo (1 + 2 y exportar reporte JSON)");
                Console.WriteLine("  [0] Salir");
                Console.Write("\n> ");

                var opcion = Console.ReadLine()?.Trim();
                hallazgos.Clear();

                if (opcion == "1")
                {
                    EscaneoNormal();
                    MostrarResultados();
                }
                else if (opcion == "2")
                {
                    EscaneoBypassForense();
                    MostrarResultados();
                }
                else if (opcion == "3")
                {
                    EscaneoNormal();
                    EscaneoBypassForense();
                    MostrarResultados();
                    ExportarReporte();
                }
                else if (opcion == "0")
                {
                    break;
                }
                Console.WriteLine();
            }
        }

        static bool EsAdministrador()
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }

        static void EscaneoNormal()
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("\n[*] Iniciando Módulo 1: Escaneo Normal...");
            Console.ResetColor();

            string tempPath = Path.GetTempPath().ToLower();
            string appDataPath = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData).ToLower();

            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    string nombre = proc.ProcessName.ToLower();
                    string? ruta = proc.MainModule?.FileName;
                    if (string.IsNullOrEmpty(ruta)) continue;
                    string rutaLower = ruta.ToLower();

                    // 1. Verificar nombres sospechosos
                    if (PalabrasSospechosas.Any(p => nombre.Contains(p) || rutaLower.Contains(p)))
                    {
                        string hash = CalcularSHA256(ruta);
                        hallazgos.Add(new Hallazgo
                        {
                            Modulo = "Normal",
                            NivelRiesgo = "ALTO",
                            Descripcion = $"Proceso con nombre/ruta coincidente con firma sospechosa: {proc.ProcessName}",
                            Evidencia = $"Ruta: {ruta} | SHA256: {hash}"
                        });
                    }

                    // 2. Verificar ejecutables corriendo desde TEMP o APPDATA
                    if (rutaLower.StartsWith(tempPath) || rutaLower.Contains(@"\appdata\local\temp\"))
                    {
                        string hash = CalcularSHA256(ruta);
                        hallazgos.Add(new Hallazgo
                        {
                            Modulo = "Normal",
                            NivelRiesgo = "MEDIO",
                            Descripcion = $"Ejecutable corriendo desde carpeta temporal: {proc.ProcessName}",
                            Evidencia = $"Ruta: {ruta} | SHA256: {hash}"
                        });
                    }
                }
                catch
                {
                    // Procesos protegidos del sistema no permiten leer MainModule
                }
            }
        }

        static void EscaneoBypassForense()
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("\n[*] Iniciando Módulo 2: Escaneo Bypass / Forense...");
            Console.ResetColor();

            // 1. Revisar Prefetch
            string prefetchDir = @"C:\Windows\Prefetch";
            if (Directory.Exists(prefetchDir))
            {
                try
                {
                    var archivos = Directory.GetFiles(prefetchDir, "*.pf");
                    if (archivos.Length < 10)
                    {
                        hallazgos.Add(new Hallazgo
                        {
                            Modulo = "Bypass/Forense",
                            NivelRiesgo = "CRITICO",
                            Descripcion = "Carpeta Prefetch casi vacía o limpiada recientemente.",
                            Evidencia = $"Archivos .pf encontrados: {archivos.Length}"
                        });
                    }

                    foreach (var file in archivos)
                    {
                        string name = Path.GetFileName(file).ToLower();
                        if (PalabrasSospechosas.Any(p => name.Contains(p)))
                        {
                            hallazgos.Add(new Hallazgo
                            {
                                Modulo = "Bypass/Forense",
                                NivelRiesgo = "ALTO",
                                Descripcion = "Rastro de ejecución en Prefetch sospechoso.",
                                Evidencia = $"{file} | Último uso: {File.GetLastWriteTime(file)}"
                            });
                        }
                    }
                }
                catch (UnauthorizedAccessException)
                {
                    Console.WriteLine("[!] Sin permisos para leer C:\\Windows\\Prefetch (ejecuta como Admin).");
                }
            }

            // 2. Revisar Event Logs borrados (ID 1102 en Security, ID 104 en System)
            RevisarEventLogBorrado("System", 104);
            RevisarEventLogBorrado("Security", 1102);

            // 3. Revisar archivo hosts
            string hostsPath = @"C:\Windows\System32\drivers\etc\hosts";
            if (File.Exists(hostsPath))
            {
                var lineasActivas = File.ReadAllLines(hostsPath)
                    .Where(l => !string.IsNullOrWhiteSpace(l) && !l.TrimStart().StartsWith("#"))
                    .ToList();

                if (lineasActivas.Count > 0)
                {
                    hallazgos.Add(new Hallazgo
                    {
                        Modulo = "Bypass/Forense",
                        NivelRiesgo = "MEDIO",
                        Descripcion = "Se encontraron entradas personalizadas en el archivo hosts.",
                        Evidencia = string.Join(" ; ", lineasActivas.Take(5))
                    });
                }
            }
        }

        static void RevisarEventLogBorrado(string logName, int eventId)
        {
            try
            {
                string query = $"*[System[(EventID={eventId})]]";
                var elQuery = new EventLogQuery(logName, PathType.LogName, query) { ReverseDirection = true };
                using var reader = new EventLogReader(elQuery);
                var ev = reader.ReadEvent();
                if (ev != null)
                {
                    hallazgos.Add(new Hallazgo
                    {
                        Modulo = "Bypass/Forense",
                        NivelRiesgo = "CRITICO",
                        Descripcion = $"Registro de eventos '{logName}' fue borrado (Event ID {eventId}).",
                        Evidencia = $"Fecha: {ev.TimeCreated}"
                    });
                }
            }
            catch
            {
                // Ignorar si no hay permisos de Admin para Security log
            }
        }

        static string CalcularSHA256(string ruta)
        {
            try
            {
                using var sha256 = SHA256.Create();
                using var stream = File.OpenRead(ruta);
                var hashBytes = sha256.ComputeHash(stream);
                return BitConverter.ToString(hashBytes).Replace("-", "").ToLower();
            }
            catch
            {
                return "N/A";
            }
        }

        static void MostrarResultados()
        {
            Console.WriteLine("\n--- RESULTADOS DEL ESCANEO ---");
            if (hallazgos.Count == 0)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[OK] No se encontraron hallazgos sospechosos en este chequeo.");
                Console.ResetColor();
                return;
            }

            foreach (var h in hallazgos)
            {
                Console.ForegroundColor = h.NivelRiesgo == "CRITICO" || h.NivelRiesgo == "ALTO"
                    ? ConsoleColor.Red
                    : ConsoleColor.Yellow;
                Console.WriteLine($"[{h.NivelRiesgo}] ({h.Modulo}) {h.Descripcion}");
                Console.ResetColor();
                Console.WriteLine($"   -> {h.Evidencia}");
            }
        }

        static void ExportarReporte()
        {
            string nombreArchivo = $"Reporte_PCCheckRonny_{DateTime.Now:yyyyMMdd_HHmmss}.json";
            var reporte = new
            {
                Fecha = DateTime.Now,
                Equipo = Environment.MachineName,
                Usuario = Environment.UserName,
                TotalHallazgos = hallazgos.Count,
                Hallazgos = hallazgos
            };

            string json = JsonSerializer.Serialize(reporte, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(nombreArchivo, json, Encoding.UTF8);

            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine($"\n[+] Reporte exportado en: {Path.GetFullPath(nombreArchivo)}");
            Console.ResetColor();
        }
    }
}
