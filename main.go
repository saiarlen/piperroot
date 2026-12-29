package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	"piperroot/internal/advanced"
	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/reports"
	"piperroot/scanner"
	"piperroot/terminal"
)

func command() *cobra.Command {
	var o scanner.Options
	var plain bool
	cmd := &cobra.Command{
		Use: "piperroot", Version: ev.Version,
		Short: "Investigate this Linux server and write private CSV reports",
		Long:  "Run sudo ./piperroot to choose a site scan and view results in the terminal. Live reports go beside the executable when possible, or in /root/piperroot-evidence. Use --root for a staged copy. Use advanced --help for individual forensic commands.",
		Args:  cobra.NoArgs, SilenceErrors: true, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("root") && strings.TrimSpace(o.Root) == "" {
				return errors.New("--root needs a staged directory")
			}
			if cmd.Flags().Changed("output") && strings.TrimSpace(o.Output) == "" {
				return errors.New("--output needs a directory")
			}
			tty := !plain && term.IsTerminal(0) && term.IsTerminal(1) && term.IsTerminal(2) && os.Getenv("TERM") != "dumb"
			o.Guided = o.Root == "" && o.Config == ""
			if o.Guided && tty && !o.Dry {
				return terminal.Guide(cmd.Context(), o)
			}
			var siteReport reports.SiteReport
			if o.Guided {
				o.Sites = func(report reports.SiteReport) { siteReport = report }
			}
			o.Progress = terminal.Progress(tty)
			dir, summary, err := scanner.Run(cmd.Context(), o)
			if tty {
				fmt.Fprintln(os.Stderr)
			}
			if err != nil {
				if dir != "" {
					return fmt.Errorf("incomplete scan saved in %s: %w", dir, err)
				}
				return err
			}
			if o.Dry {
				fmt.Println("Dry scan complete")
				fmt.Print(siteReport.Text())
				return nil
			}
			fmt.Printf("PiperRoot   %d findings   %d critical   %d high   %d unparsed   partial collection=%t\n", summary.Findings, summary.Levels["CRITICAL"], summary.Levels["HIGH"], summary.Unknown, summary.Case.Partial)
			fmt.Println("Reports  " + d.Clean(dir))
			fmt.Println("Check investigation-gaps.csv for missing or uncertain evidence.")
			if tty {
				return terminal.Review(cmd.Context(), dir)
			}
			if siteReport.Directory != "" {
				fmt.Println("Website report  " + d.Clean(siteReport.Directory) + "/site-report.txt")
			}
			return nil
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&o.Root, "root", "", "staged evidence directory instead of live collection")
	flags.StringVar(&o.Output, "output", "", "private evidence directory (chosen automatically when omitted)")
	flags.StringVar(&o.Host, "host", "", "host label for this investigation")
	flags.StringVar(&o.Config, "config", "", "optional JSON scope and resource limits")
	flags.StringVar(&o.Timezone, "timezone", "", "timezone for records without an offset (default UTC)")
	flags.StringVar(&o.Baseline, "baseline", "", "trusted comparison tree or manifest")
	flags.BoolVar(&plain, "non-interactive", false, "finish after writing reports")
	flags.BoolVar(&o.Dry, "dry-run", false, "preview discovered sites and log availability")
	cmd.CompletionOptions.DisableDefaultCmd = true
	cmd.AddCommand(&cobra.Command{Use: "open RUN", Short: "Browse a saved investigation", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		hasSiteReport, err := reports.VerifyReports(cmd.Context(), args[0])
		if errors.Is(err, reports.ErrLegacy) {
			fmt.Fprintln(os.Stderr, err)
		} else if err != nil {
			return err
		}
		if hasSiteReport {
			report, err := reports.LoadSiteReport(args[0])
			if err != nil {
				return err
			}
			return terminal.ReviewSites(cmd.Context(), report)
		}
		return terminal.Review(cmd.Context(), args[0])
	}})
	extra := advanced.Command()
	extra.Use = "advanced"
	extra.Short = "Individual evidence, analysis and cross-server commands"
	cmd.AddCommand(extra)
	return cmd
}

func main() {
	syscall.Umask(0077)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	cmd := command()
	if len(os.Args) > 1 {
		for _, c := range cmd.Commands() {
			if c.Name() == "advanced" {
				for _, sub := range c.Commands() {
					if os.Args[1] == sub.Name() {
						cmd.SetArgs(append([]string{"advanced"}, os.Args[1:]...))
						break
					}
				}
			}
		}
	}
	if err := cmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "PiperRoot  "+d.Clean(err.Error()))
		os.Exit(1)
	}
}
