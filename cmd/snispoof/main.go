package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"sni-spoofing-go/pkg/inject"
	"sni-spoofing-go/pkg/proxy"
	"sni-spoofing-go/pkg/spoof"
)

var (
	cfgFile string
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:   "snispoof",
	Short: "A network utility to bypass DPI by spoofing SNI",
	Long: `SNI-Spoofing Go Implementation. 
Bypasses Deep Packet Inspection by injecting fake TLS Client Hello packets.`,
	Run: func(cmd *cobra.Command, args []string) {
		method := viper.GetString("method")
		fakeSNI := viper.GetString("fake_sni")
		ttl := viper.GetInt("ttl")
		port := viper.GetInt("port")
		queue := viper.GetInt("queue")
		connectIP := viper.GetString("connect_ip")
		listenAddr := viper.GetString("listen")
		remoteAddr := viper.GetString("remote")

		if listenAddr != "" && remoteAddr == "" {
			log.Fatal("Remote address (--remote) is required in relay mode")
		}

		fmt.Printf("Starting SNI Spoofing...\n")

		d, err := inject.NewDiverter(uint16(queue))
		if err != nil {
			log.Fatalf("Failed to initialize diverter: %v", err)
		}
		defer d.Close()

		// If in relay mode, we might want to update the filter to include the remote IP
		if listenAddr != "" && connectIP == "" {
			host, _, err := net.SplitHostPort(remoteAddr)
			if err == nil {
				ips, err := net.LookupIP(host)
				if err == nil && len(ips) > 0 {
					connectIP = ips[0].String()
				}
			}
		}

		fmt.Printf("Method: %s, Fake SNI: %s, TTL: %d, Port: %d, Target IP: %s\n", method, fakeSNI, ttl, port, connectIP)

		// Filter for WinDivert
		filter := fmt.Sprintf("tcp and (tcp.DstPort == %d or tcp.SrcPort == %d)", port, port)
		if connectIP != "" {
			filter = fmt.Sprintf("tcp and (ip.DstAddr == %s or ip.SrcAddr == %s) and (tcp.DstPort == %d or tcp.SrcPort == %d)", connectIP, connectIP, port, port)
		}

		if err := d.Start(filter); err != nil {
			log.Fatalf("Failed to start diverter: %v", err)
		}

		engine := spoof.NewEngine(d, method, ttl, fakeSNI, port, connectIP)
		go func() {
			if err := engine.Run(); err != nil {
				log.Fatalf("Engine error: %v", err)
			}
		}()

		if listenAddr != "" {
			p := proxy.NewListener(listenAddr, remoteAddr)
			if err := p.Start(); err != nil {
				log.Fatalf("Proxy error: %v", err)
			}
		} else {
			// Keep alive if not in relay mode
			select {}
		}
	},
}

func init() {
	cobra.OnInitialize(initConfig)

	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is ./config.json)")

	rootCmd.Flags().StringP("method", "m", "wrong_seq", "Bypass method: wrong_seq or ttl")
	rootCmd.Flags().StringP("fake-sni", "s", "www.google.com", "Fake SNI to use for spoofing")
	rootCmd.Flags().IntP("ttl", "t", 5, "TTL value for the 'ttl' bypass method")
	rootCmd.Flags().IntP("port", "p", 443, "Target port to intercept")
	rootCmd.Flags().IntP("queue", "q", 1, "NFQUEUE number (Linux only)")
	rootCmd.Flags().String("connect-ip", "", "Target IP to spoof (optional)")
	rootCmd.Flags().StringP("listen", "l", "", "Listen address for relay mode (e.g. :40443)")
	rootCmd.Flags().StringP("remote", "r", "", "Remote address for relay mode (e.g. example.com:443)")

	viper.BindPFlag("method", rootCmd.Flags().Lookup("method"))
	viper.BindPFlag("fake_sni", rootCmd.Flags().Lookup("fake-sni"))
	viper.BindPFlag("ttl", rootCmd.Flags().Lookup("ttl"))
	viper.BindPFlag("port", rootCmd.Flags().Lookup("port"))
	viper.BindPFlag("queue", rootCmd.Flags().Lookup("queue"))
	viper.BindPFlag("connect_ip", rootCmd.Flags().Lookup("connect-ip"))
	viper.BindPFlag("listen", rootCmd.Flags().Lookup("listen"))
	viper.BindPFlag("remote", rootCmd.Flags().Lookup("remote"))
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		viper.AddConfigPath(".")
		viper.SetConfigName("config")
		viper.SetConfigType("json")
	}

	viper.AutomaticEnv()
	viper.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))

	if err := viper.ReadInConfig(); err == nil {
		fmt.Println("Using config file:", viper.ConfigFileUsed())
	}
}
