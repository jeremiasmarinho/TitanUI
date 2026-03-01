// build.rs — configura o linker para encontrar wpcap.lib do Npcap SDK
//
// O cargo executa este ficheiro antes de compilar o crate.
// Usamos `cargo:rustc-link-search` para adicionar o diretório do SDK
// ao caminho de pesquisa do linker (link.exe no Windows).

use std::env;
use std::path::PathBuf;

fn main() {
    // Candidatos para o diretório do Npcap SDK (ordem de prioridade)
    // HOME do utilizador (ex: C:\Users\Jeremias Marinho)
    let home = env::var("USERPROFILE").unwrap_or_default();

    let candidatos: Vec<PathBuf> = vec![
        // 1. Variável de ambiente definida pelo utilizador
        env::var("NPCAP_SDK_DIR").ok().map(PathBuf::from).unwrap_or_default(),

        // 2. SDK extraído na pasta do utilizador (caminho desta máquina)
        PathBuf::from(&home).join("npcap-sdk").join("Lib").join("x64"),

        // 3. Localização padrão do instalador do Npcap SDK
        PathBuf::from(r"C:\Program Files\Npcap\SDK\Lib\x64"),

        // 4. Localização alternativa comum
        PathBuf::from(r"C:\npcap-sdk\Lib\x64"),

        // 5. Pasta local ao projeto (para CI ou portabilidade)
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("npcap-sdk")
            .join("Lib")
            .join("x64"),
    ];

    let sdk_dir = candidatos
        .into_iter()
        .filter(|p| p.join("wpcap.lib").exists())
        .next();

    match sdk_dir {
        Some(dir) => {
            // Informa o cargo onde procurar wpcap.lib
            println!("cargo:rustc-link-search=native={}", dir.display());
            println!("cargo:rustc-link-lib=wpcap");
            println!("cargo:rustc-link-lib=Packet");
        }
        None => {
            // Mensagem de erro clara com instruções de instalação
            panic!(
                "\n\
                =====================================================\n\
                ERRO: Npcap SDK nao encontrado.\n\
                \n\
                Solucoes (escolha uma):\n\
                \n\
                1. Instale o Npcap SDK:\n\
                   https://npcap.com/dist/npcap-sdk-1.13.zip\n\
                   Extraia para: C:\\npcap-sdk\\\n\
                \n\
                2. Defina a variavel de ambiente:\n\
                   $env:NPCAP_SDK_DIR = 'C:\\seu\\caminho\\Lib\\x64'\n\
                   cargo build\n\
                \n\
                3. Coloque o SDK na pasta do projeto:\n\
                   sniffer-core\\npcap-sdk\\Lib\\x64\\wpcap.lib\n\
                =====================================================\n\
                "
            );
        }
    }
}
