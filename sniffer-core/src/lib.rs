//! sniffer-core — motor de captura de pacotes
//!
//! Compilado como cdylib (DLL com C ABI).
//! Comunicação com o C# via P/Invoke (FFI).
//!
//! Fase 1: ponte FFI validada com dados básicos (sem parsing profundo de IP/TCP).

use pcap::{Capture, Device, Error as PcapError};
use std::ffi::CStr;
use std::os::raw::c_char;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::thread::JoinHandle;

// ─────────────────────────────────────────────────────────────────────────────
// STRUCT DE DADOS
// ─────────────────────────────────────────────────────────────────────────────

/// Informação de um pacote enviada ao C# via callback.
///
/// # Segurança de Memória
/// `#[repr(C)]` é **obrigatório**: garante que o compilador Rust não reordene
/// nem adicione padding silencioso nos campos. Sem isto, o `[StructLayout]`
/// do C# leria bytes errados e o programa teria comportamento indefinido.
#[repr(C)]
pub struct PacketInfo {
    pub src_ip:   [u8; 4],  // IP de origem  (placeholder na Fase 1)
    pub dst_ip:   [u8; 4],  // IP de destino (placeholder na Fase 1)
    pub src_port: u16,       // Porta de origem
    pub dst_port: u16,       // Porta de destino
    pub protocol: u8,        // Protocolo IP (6=TCP, 17=UDP, …)
    pub _pad:     u8,        // Padding explícito — alinha `length` em 4 bytes,
                             // espelhando o LayoutKind.Sequential do C#
    pub length:   u32,       // Tamanho real do pacote em bytes
}

// ─────────────────────────────────────────────────────────────────────────────
// TIPO DO CALLBACK
// ─────────────────────────────────────────────────────────────────────────────

/// Ponteiro para o delegate C# chamado a cada pacote capturado.
///
/// `extern "C"` garante a convenção de chamada cdecl (padrão no Windows x64),
/// que é o que o `[UnmanagedFunctionPointer(CallingConvention.Cdecl)]` do C# espera.
pub type PacketCallback = extern "C" fn(*const PacketInfo);

// ─────────────────────────────────────────────────────────────────────────────
// ESTADO GLOBAL
// ─────────────────────────────────────────────────────────────────────────────

/// Flag de parada — lida/escrita atomicamente entre a thread principal e
/// a thread de captura. `Relaxed` é suficiente: apenas queremos que o valor
/// seja visto eventualmente, sem necessidade de ordenação de memória forte.
static FLAG_PARAR: AtomicBool = AtomicBool::new(false);

/// Callback registado pelo C#. `Mutex` garante acesso seguro entre threads.
static CALLBACK: LazyLock<Mutex<Option<PacketCallback>>> =
    LazyLock::new(|| Mutex::new(None));

/// Handle da thread de captura — guardado para fazer `join` no encerramento.
static THREAD_HANDLE: LazyLock<Mutex<Option<JoinHandle<()>>>> =
    LazyLock::new(|| Mutex::new(None));

// ═════════════════════════════════════════════════════════════════════════════
// FUNÇÕES EXPORTADAS — chamadas pelo C# via P/Invoke
// ═════════════════════════════════════════════════════════════════════════════

/// Regista o delegate C# que será invocado a cada pacote capturado.
///
/// **Deve ser chamado antes de `iniciar_captura`.**
///
/// # Contrato com o C#
/// O caller DEVE pinar o delegate com `GCHandle.Alloc(cb, GCHandleType.Normal)`
/// antes de chamar esta função. O GC do .NET pode mover objetos na memória;
/// sem pinagem, este ponteiro torna-se inválido e o programa crasha.
#[no_mangle]
pub extern "C" fn registrar_callback(cb: PacketCallback) {
    *CALLBACK.lock().unwrap() = Some(cb);
}

/// Inicia a captura de pacotes numa thread dedicada.
///
/// # Parâmetros (strings C terminadas em `\0`)
/// - `interface` — nome da interface (ex: `"eth0"`, `"\Device\NPF_{...}"`)
/// - `filtro`    — expressão BPF (ex: `"tcp"`, `"udp port 53"`, `""` = tudo)
///
/// # Segurança de Memória — Conversão de Strings C → Rust
/// Os ponteiros `*const c_char` vêm do C# via `Marshal.StringToHGlobalAnsi`.
/// A conversão com `CStr::from_ptr` é `unsafe` pelos seguintes motivos:
///
/// 1. **Nulidade**: o ponteiro pode ser nulo → verificamos antes de usar.
/// 2. **Terminação**: a string deve terminar em `\0` → garantido pelo Marshal do C#.
/// 3. **Validade da memória**: o ponteiro deve ser válido durante a chamada
///    → garantido, pois fazemos `.to_owned()` imediatamente (copia para `String`
///    no heap Rust, libertando a dependência do ponteiro C# após a cópia).
#[no_mangle]
pub extern "C" fn iniciar_captura(interface: *const c_char, filtro: *const c_char) {
    // ── Conversão segura: ponteiro C# → String Rust ───────────────────────────
    let iface = unsafe {
        if interface.is_null() {
            eprintln!("[sniffer-core] ERRO: interface é nula.");
            return;
        }
        // `.to_owned()` copia os bytes para o heap Rust — o ponteiro C pode
        // ser libertado após esta linha sem causar use-after-free.
        match CStr::from_ptr(interface).to_str() {
            Ok(s) => s.to_owned(),
            Err(_) => { eprintln!("[sniffer-core] ERRO: interface não é UTF-8."); return; }
        }
    };

    let filtro = unsafe {
        if filtro.is_null() {
            String::new()
        } else {
            CStr::from_ptr(filtro).to_str().unwrap_or("").to_owned()
        }
    };

    // ── Obtém o callback registado ────────────────────────────────────────────
    let callback = match *CALLBACK.lock().unwrap() {
        Some(cb) => cb,
        None => {
            eprintln!("[sniffer-core] ERRO: callback não registado. Chame registrar_callback primeiro.");
            return;
        }
    };

    // ── Reseta a flag de parada para nova sessão ──────────────────────────────
    FLAG_PARAR.store(false, Ordering::Relaxed);

    // ── Inicia a thread de captura ────────────────────────────────────────────
    // `move` transfere `iface`, `filtro` e `callback` para a nova thread.
    // `callback` é um `fn pointer` (Copy) — seguro de mover entre threads.
    let handle = std::thread::spawn(move || {
        loop_captura(iface, filtro, callback);
    });

    *THREAD_HANDLE.lock().unwrap() = Some(handle);
}

/// Para a captura e aguarda a thread terminar completamente (join).
///
/// # Contrato com o C#
/// `GCHandle.Free()` do delegate só deve ser chamado **após** esta função
/// retornar. Enquanto a thread de captura estiver activa, pode invocar o
/// callback a qualquer momento; libertar o GCHandle antes causaria crash.
#[no_mangle]
pub extern "C" fn parar_captura() {
    // Sinaliza a thread para sair do loop
    FLAG_PARAR.store(true, Ordering::Relaxed);

    // `take()` remove o handle do static (deixa `None`) e retorna-o
    let handle = THREAD_HANDLE.lock().unwrap().take();

    if let Some(h) = handle {
        // Bloqueia até a thread terminar — garante que nenhum callback
        // será chamado após esta função retornar.
        let _ = h.join();
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// LOOP DE CAPTURA — corre na thread dedicada
// ═════════════════════════════════════════════════════════════════════════════

fn loop_captura(iface: String, filtro: String, callback: PacketCallback) {
    // ── Abre o dispositivo pcap ───────────────────────────────────────────────
    // `from_device` aceita `&str` — o pcap crate encontra o dispositivo pelo nome.
    let inactive = match Capture::from_device(iface.as_str()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[sniffer-core] Dispositivo '{iface}' não encontrado: {e}");
            return;
        }
    };

    let mut cap = match inactive
        .promisc(true)    // modo promíscuo: captura pacotes não endereçados a esta NIC
        .snaplen(65535)   // captura o pacote completo (max. bytes por pacote)
        .timeout(100)     // timeout em ms — permite que o loop verifique FLAG_PARAR
        .open()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[sniffer-core] Erro ao abrir captura: {e}");
            return;
        }
    };

    // ── Aplica o filtro BPF (executado no kernel — antes de chegar ao Rust) ───
    // Pacotes descartados pelo filtro nunca saem do driver Npcap,
    // reduzindo drasticamente o overhead no user space.
    if !filtro.is_empty() {
        if let Err(e) = cap.filter(&filtro, true) {
            eprintln!("[sniffer-core] Filtro BPF inválido ('{filtro}'): {e}. A continuar sem filtro.");
        }
    }

    eprintln!("[sniffer-core] Captura iniciada em '{iface}' | filtro: '{filtro}'");

    // ── Loop principal ────────────────────────────────────────────────────────
    loop {
        if FLAG_PARAR.load(Ordering::Relaxed) {
            break;
        }

        match cap.next_packet() {
            Ok(packet) => {
                // ── FASE 1: dados básicos — apenas tamanho real do pacote ─────
                // IPs, portas e protocolo serão extraídos na Fase 4.
                // O objectivo desta fase é apenas validar que:
                //   a) o pcap captura pacotes,
                //   b) a chamada do callback chega ao C# sem crash,
                //   c) o C# recebe `length` com o valor correcto.
                let info = PacketInfo {
                    src_ip:   [0, 0, 0, 0],
                    dst_ip:   [0, 0, 0, 0],
                    src_port: 0,
                    dst_port: 0,
                    protocol: 0,
                    _pad:     0,
                    length:   packet.header.len,  // ← único campo real nesta fase
                };

                // ── Chama o delegate do C# ────────────────────────────────────
                // SAFETY:
                //   - `info` vive na stack desta thread durante toda a chamada.
                //   - O C# deve ler/copiar os dados ANTES de retornar do callback.
                //   - Nunca passamos uma referência que o C# possa guardar além
                //     da duração do callback (o ponteiro torna-se inválido após o retorno).
                callback(&info as *const PacketInfo);
            }

            Err(PcapError::TimeoutExpired) => {
                // Timeout normal do pcap — não é um erro.
                // Volta ao início do loop para verificar FLAG_PARAR.
                continue;
            }

            Err(e) => {
                eprintln!("[sniffer-core] Erro fatal no loop de captura: {e}");
                break;
            }
        }
    }

    // `cap` é dropado aqui automaticamente — Rust chama pcap_close() via Drop.
    eprintln!("[sniffer-core] Captura encerrada em '{iface}'.");
}
