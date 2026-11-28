package cli

import (
	"github.com/spf13/cobra"
	"strconv"

	"server-analytic/internal/i18n"
)

// usageTemplate es la plantilla de uso de cobra traducida al español (FR-035).
var usageTemplate = i18n.T("help.usage") + `{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [comando]{{end}}{{if gt (len .Aliases) 0}}

` + i18n.T("help.aliases") + `
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

` + i18n.T("help.examples") + `
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}

` + i18n.T("help.commands") + `{{range .Commands}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

` + i18n.T("help.flags") + `
{{.LocalFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

` + i18n.T("help.global_flags") + `
{{.InheritedFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableSubCommands}}

` + `{{printf ` + strconv.Quote(i18n.T("help.more")) + ` .CommandPath}}{{end}}
`

// localize aplica la plantilla y traduce los flags/comandos automáticos de cobra.
func localize(root *cobra.Command) {
	root.SetHelpCommand(&cobra.Command{
		Use:   "help [comando]",
		Short: "Muestra la ayuda de cualquier comando",
		Run: func(c *cobra.Command, args []string) {
			cmd, _, e := c.Root().Find(args)
			if cmd == nil || e != nil {
				_ = c.Root().Usage()
				return
			}
			_ = cmd.Help()
		},
	})
	root.CompletionOptions.DisableDefaultCmd = true
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.SetUsageTemplate(usageTemplate)
		c.InitDefaultHelpFlag()
		if f := c.Flags().Lookup("help"); f != nil {
			f.Usage = i18n.T("help.help_flag")
		}
		if c == root {
			c.InitDefaultVersionFlag()
			if f := c.Flags().Lookup("version"); f != nil {
				f.Usage = i18n.T("cli.version.short")
			}
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(root)
}
