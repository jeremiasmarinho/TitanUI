using System.Collections.ObjectModel;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using System.Windows;
using TitanUI.Interop;

namespace TitanUI;

// ─────────────────────────────────────────────────────────────────────────────
// VIEW MODEL — item exibido em cada linha do DataGrid
// ─────────────────────────────────────────────────────────────────────────────
public sealed class PacoteViewModel
{
    public int    Index       { get; init; }
    public string SrcIpString { get; init; } = "";
    public string DstIpString { get; init; } = "";
    public ushort SrcPort     { get; init; }
    public ushort DstPort     { get; init; }
    public string ProtocolName{ get; init; } = "";
    public uint   Length      { get; init; }

    public PacoteViewModel(int index, PacketInfo info)
    {
        Index        = index;
        SrcIpString  = info.SrcIpString;
        DstIpString  = info.DstIpString;
        SrcPort      = info.SrcPort;
        DstPort      = info.DstPort;
        ProtocolName = info.ProtocolName;
        Length       = info.Length;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// MAIN WINDOW
// ─────────────────────────────────────────────────────────────────────────────
public partial class MainWindow : Window
{
    // ── Constantes ────────────────────────────────────────────────────────────
    private const int MaxPacotes = 500;   // limite de linhas na tabela

    // ── Estado da captura ─────────────────────────────────────────────────────

    // Delegate que será passado ao Rust via registrar_callback.
    // Guardado em campo para impedir que o GC o colecte entre chamadas.
    private PacketCallback? _callback;

    // GCHandle pina o delegate em memória fixa — o GC não pode movê-lo.
    // Sem isto, o ponteiro enviado ao Rust torna-se inválido e o processo crasha.
    private GCHandle _gcHandle;

    // ── Canal thread-safe entre a thread Rust e a UI thread ───────────────────
    //
    // Bounded(1000): se a UI não acompanhar a velocidade de captura,
    // os pacotes mais antigos são descartados (DropOldest) em vez de
    // consumir memória sem limite.
    private readonly Channel<PacketInfo> _canal =
        Channel.CreateBounded<PacketInfo>(new BoundedChannelOptions(1000)
        {
            FullMode = BoundedChannelFullMode.DropOldest
        });

    // CancellationToken para encerrar o loop consumidor ao fechar a janela
    private CancellationTokenSource _cts = new();

    // ── Dados para o DataGrid ─────────────────────────────────────────────────
    private readonly ObservableCollection<PacoteViewModel> _pacotes = [];
    private int _totalPacotes;

    // ─────────────────────────────────────────────────────────────────────────
    // INICIALIZAÇÃO
    // ─────────────────────────────────────────────────────────────────────────
    public MainWindow()
    {
        InitializeComponent();
        GridPacotes.ItemsSource = _pacotes;

        CarregarInterfaces();

        // Inicia o loop assíncrono que consome o canal na UI thread.
        // O `_ =` descarta a Task — erros são tratados internamente.
        _ = ConsumirCanalAsync(_cts.Token);
    }

    // Popula o ComboBox com as interfaces disponíveis via pcap
    private void CarregarInterfaces()
    {
        // Por agora, interfaces comuns no Windows com Npcap.
        // Na Fase 2 isto será substituído por listar_interfaces() da DLL.
        var sugestoes = new[]
        {
            @"\Device\NPF_Loopback",
            "eth0", "Wi-Fi", "Ethernet", "lo"
        };

        foreach (var s in sugestoes)
            CmbInterface.Items.Add(s);

        if (CmbInterface.Items.Count > 0)
            CmbInterface.SelectedIndex = 0;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // LOOP CONSUMIDOR — corre na UI thread via await
    //
    // `await foreach` processa um pacote de cada vez, sempre de volta
    // à UI thread (SynchronizationContext do WPF é preservado pelo await).
    // Nunca bloqueia a interface — o `await` liberta a thread enquanto
    // não há pacotes.
    // ─────────────────────────────────────────────────────────────────────────
    private async Task ConsumirCanalAsync(CancellationToken ct)
    {
        await foreach (var info in _canal.Reader.ReadAllAsync(ct))
        {
            _totalPacotes++;

            // Limita a tabela para não consumir memória sem limite
            if (_pacotes.Count >= MaxPacotes)
                _pacotes.RemoveAt(0);

            _pacotes.Add(new PacoteViewModel(_totalPacotes, info));

            // Auto-scroll para a última linha
            GridPacotes.ScrollIntoView(_pacotes[^1]);

            // Atualiza contador no rodapé
            TxtContador.Text = $"{_totalPacotes:N0} pacotes";
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // CALLBACK DO RUST — chamado numa thread nativa (NÃO é a UI thread)
    //
    // REGRA CRÍTICA: esta função NÃO pode tocar em nenhum elemento WPF.
    // Apenas enfileira os dados no canal com TryWrite (sem bloqueio).
    // O loop ConsumirCanalAsync, na UI thread, trata da actualização visual.
    // ─────────────────────────────────────────────────────────────────────────
    private void OnPacketRecebido(IntPtr ptr)
    {
        // SAFETY: o ponteiro aponta para uma PacketInfo na stack do Rust,
        // válida durante toda esta chamada. Fazemos Marshal imediatamente
        // para copiar os dados para o heap .NET antes de retornar.
        var info = Marshal.PtrToStructure<PacketInfo>(ptr);

        // TryWrite nunca bloqueia — se o canal estiver cheio, descarta o pacote
        // (configurado com DropOldest). O Rust continua sem esperar.
        _canal.Writer.TryWrite(info);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // BOTÃO INICIAR
    // ─────────────────────────────────────────────────────────────────────────
    private void BtnIniciar_Click(object sender, RoutedEventArgs e)
    {
        var iface = CmbInterface.Text?.Trim();
        if (string.IsNullOrEmpty(iface))
        {
            MessageBox.Show("Selecione ou escreva o nome da interface de rede.",
                            "Titan V3", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var filtro = TxtFiltro.Text?.Trim() ?? "";

        try
        {
            // 1. Cria o delegate e pina-o em memória fixa
            _callback = OnPacketRecebido;
            _gcHandle = GCHandle.Alloc(_callback, GCHandleType.Normal);

            // 2. Regista o callback no Rust
            SnifferInterop.registrar_callback(_callback);

            // 3. Inicia a captura (spawn da thread no Rust)
            SnifferInterop.iniciar_captura(iface, filtro);

            // 4. Atualiza UI
            BtnIniciar.IsEnabled = false;
            BtnParar.IsEnabled   = true;
            CmbInterface.IsEnabled = false;
            TxtFiltro.IsEnabled  = false;
            TxtStatus.Text = $"A capturar em '{iface}'" +
                             (filtro.Length > 0 ? $" | filtro: {filtro}" : "") + "…";
        }
        catch (DllNotFoundException)
        {
            MessageBox.Show("sniffer.dll não encontrada.\n" +
                            "Compile o sniffer-core (cargo build --release) e " +
                            "copie a DLL para a pasta do executável.",
                            "Titan V3", MessageBoxButton.OK, MessageBoxImage.Error);
            LimparHandles();
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Erro ao iniciar captura:\n{ex.Message}",
                            "Titan V3", MessageBoxButton.OK, MessageBoxImage.Error);
            LimparHandles();
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // BOTÃO PARAR
    // ─────────────────────────────────────────────────────────────────────────
    private void BtnParar_Click(object sender, RoutedEventArgs e)
    {
        PararCaptura();
    }

    private void PararCaptura()
    {
        try
        {
            // parar_captura() bloqueia até a thread Rust fazer join.
            // Só depois é seguro libertar o GCHandle.
            SnifferInterop.parar_captura();
        }
        catch { /* DLL pode não estar carregada */ }
        finally
        {
            LimparHandles();
        }

        BtnIniciar.IsEnabled   = true;
        BtnParar.IsEnabled     = false;
        CmbInterface.IsEnabled = true;
        TxtFiltro.IsEnabled    = true;
        TxtStatus.Text = $"Captura parada. {_totalPacotes:N0} pacotes recebidos.";
    }

    // Liberta o GCHandle — só chamar APÓS o Rust ter parado
    private void LimparHandles()
    {
        if (_gcHandle.IsAllocated)
            _gcHandle.Free();

        _callback = null;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // BOTÃO LIMPAR
    // ─────────────────────────────────────────────────────────────────────────
    private void BtnLimpar_Click(object sender, RoutedEventArgs e)
    {
        _pacotes.Clear();
        _totalPacotes = 0;
        TxtContador.Text = "0 pacotes";
    }

    // ─────────────────────────────────────────────────────────────────────────
    // FECHO DA JANELA — encerramento seguro
    // ─────────────────────────────────────────────────────────────────────────
    private void Window_Closing(object sender, System.ComponentModel.CancelEventArgs e)
    {
        // Para a captura se estiver activa
        if (BtnParar.IsEnabled)
            PararCaptura();

        // Cancela o loop consumidor do canal
        _cts.Cancel();
    }
}
