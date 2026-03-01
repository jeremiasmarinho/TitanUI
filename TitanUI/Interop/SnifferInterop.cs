using System.Runtime.InteropServices;

namespace TitanUI.Interop;

// ─────────────────────────────────────────────────────────────────────────────
// STRUCT — espelho exacto da PacketInfo Rust (#[repr(C)])
//
// LayoutKind.Sequential garante que o CLR não reordena os campos.
// Pack = 1 elimina padding implícito — deve corresponder ao _pad explícito
// definido no Rust para que os offsets de cada campo sejam idênticos.
// ─────────────────────────────────────────────────────────────────────────────
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct PacketInfo
{
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)]
    public byte[] SrcIp;

    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)]
    public byte[] DstIp;

    public ushort SrcPort;
    public ushort DstPort;
    public byte   Protocol;
    public byte   Pad;       // corresponde ao _pad: u8 do Rust
    public uint   Length;

    // Helper: formata o IP de origem como string legível
    public string SrcIpString => SrcIp is null ? "—" : string.Join(".", SrcIp);
    public string DstIpString => DstIp is null ? "—" : string.Join(".", DstIp);

    public string ProtocolName => Protocol switch
    {
        6  => "TCP",
        17 => "UDP",
        1  => "ICMP",
        _  => $"({Protocol})"
    };
}

// ─────────────────────────────────────────────────────────────────────────────
// DELEGATE — ponteiro de função enviado ao Rust via registrar_callback
//
// [UnmanagedFunctionPointer] com Cdecl é obrigatório:
//   • Cdecl = o caller (Rust) limpa a stack → convencção padrão no Windows x64
//   • Sem este atributo, o CLR assume StdCall e a stack fica corrompida
// ─────────────────────────────────────────────────────────────────────────────
[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
public delegate void PacketCallback(IntPtr packetPtr);

// ─────────────────────────────────────────────────────────────────────────────
// INTEROP — importações P/Invoke para sniffer.dll
// ─────────────────────────────────────────────────────────────────────────────
public static class SnifferInterop
{
    private const string Dll = "sniffer.dll";

    /// <summary>Regista o delegate C# que será invocado a cada pacote.</summary>
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern void registrar_callback(PacketCallback cb);

    /// <summary>
    /// Inicia a captura na interface indicada, com o filtro BPF fornecido.
    /// Passa string vazia em <paramref name="filtro"/> para capturar tudo.
    /// </summary>
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl,
               CharSet = CharSet.Ansi)]
    public static extern void iniciar_captura(string iface, string filtro);

    /// <summary>
    /// Para a captura e aguarda a thread Rust terminar (join interno).
    /// Só chamar GCHandle.Free() após este método retornar.
    /// </summary>
    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern void parar_captura();
}
