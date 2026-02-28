using System;
using System.Runtime.InteropServices;
using System.Windows;

namespace TitanUI
{
    public partial class MainWindow : Window
    {
        // Importando a DLL compilada pelo Rust.
        // O C# procurará o arquivo 'sniffer.dll' na mesma pasta do executável.
        [DllImport("sniffer.dll", CallingConvention = CallingConvention.Cdecl)]
        public static extern int listar_interfaces_rede();

        public MainWindow()
        {
            InitializeComponent();
        }

        private void BtnListar_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                // Chama a função do Rust
                int quantidade = listar_interfaces_rede();

                // Exibe o resultado na interface
                MessageBox.Show($"O motor Rust executou com sucesso!\n{quantidade} interfaces foram encontradas.", "Informação");
            }
            catch (DllNotFoundException)
            {
                MessageBox.Show("Erro: A biblioteca 'sniffer.dll' não foi encontrada na pasta do executável.", "Erro de FFI");
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Ocorreu um erro: {ex.Message}", "Erro");
            }
        }
    }
}