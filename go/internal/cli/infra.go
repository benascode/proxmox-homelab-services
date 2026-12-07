package cli

import (
	"context"

	"github.com/spf13/cobra"
)

func (a *app) infraCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "infra",
		Short: "Work with config/infrastructure.yml",
	}
	cmd.AddCommand(a.simple("sync",
		"Sync the LXC template and VM template ID with the host", a.runInfraSync))
	return cmd
}

func (a *app) runInfraSync(ctx context.Context) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	infra := a.infra
	a.step("Syncing %s with %s", infra.Path(), s.host)
	if tmpl, err := s.latestLocalTemplate(ctx, infra.Proxmox.FileStorage, infra.Templates.LXCPrefix); err != nil {
		a.warn("%v", err)
	} else if err := a.report(infra.SyncLXCTemplate(tmpl, infra.Templates.LXCPrefix)); err != nil {
		return err
	}
	id, err := s.templateID(ctx, infra.Templates.VMName)
	if err != nil {
		return err
	}
	if id == 0 {
		a.warn("VM template %s not found - run \"pvelabctl pve vm-template\"", infra.Templates.VMName)
		return nil
	}
	return a.report(infra.SyncVMTemplate(id))
}
