class PSVResignerForm : Windows.Forms.Form {
    hidden static [string] $Title = "PSV Resigner"
    hidden [string] $PSVPath
    hidden [Windows.Forms.Label] $PSVInfo

    PSVResignerForm() {
        $this.Text = [PSVResignerForm]::Title
        $this.Size = [Drawing.Size]::new(390, 140)
        $this.StartPosition = "CenterScreen"
        $this.FormBorderStyle = [Windows.Forms.FormBorderStyle]::FixedSingle
        $this.MaximizeBox = $false
        $this.MinimizeBox = $true

        $toolbar = [Windows.Forms.ToolStrip]::new()
        $toolbar.Dock = [Windows.Forms.DockStyle]::Top
        $toolbar.GripStyle = [Windows.Forms.ToolStripGripStyle]::Hidden

        $open = [Windows.Forms.ToolStripButton]::new("Open")
        $resign = [Windows.Forms.ToolStripButton]::new("Resign")

        $open.Add_Click({
            param($sender)

            $sender.GetCurrentParent().FindForm().OpenPSV()
        })

        $resign.Add_Click({
            param($sender)

            $sender.GetCurrentParent().FindForm().ResignPSV()
        })

        [void] $toolbar.Items.Add($open)
        [void] $toolbar.Items.Add($resign)
        [void] $this.Controls.Add($toolbar)

        $this.PSVInfo = [Windows.Forms.Label]::new()
        $this.PSVInfo.Location = [Drawing.Point]::new(5, 30)
        $this.PSVInfo.Size = [Drawing.Size]::new(390, 70)
        $this.Controls.Add($this.PSVInfo)
    }

    hidden [void] OpenPSV() {
        $dialog = [Windows.Forms.OpenFileDialog]::new()
        $dialog.Title = "Open PSV"
        $dialog.Filter = "PSV files (*.psv)|*.psv"
        $dialog.Multiselect = $false

        if($dialog.ShowDialog() -eq [Windows.Forms.DialogResult]::OK) {
            $this.PSVPath = $dialog.FileName
            $this.PrintPSV()
        }

        $dialog.Dispose()
    }

    hidden [void] PrintPSV() {
        try {
            $info = [PSVResigner]::GetPSVInfo($this.PSVPath)

            $sb = [Text.StringBuilder]::new()
            [void] $sb.AppendLine("Save: $([IO.Path]::GetFileName($this.PSVPath))")

            if($info.validMagic) {
                [void] $sb.AppendLine("Magic: $($info.magic)")
            }
            else {
                [void] $sb.AppendLine("Magic: $($info.magic) (invalid)")
            }

            [void] $sb.AppendLine("Type: $($info.type)")

            if($info.validSign) {
                [void] $sb.Append("Signature: $($info.sign)")
            }
            else {
                [void] $sb.Append("Signature: $($info.sign) (invalid)")
            }

            $this.PSVInfo.Text = $sb.ToString()
        }
        catch {
            [void] [Windows.Forms.MessageBox]::Show("Unable to print PSV: $($_.Exception.Message)", "Error", [Windows.Forms.MessageBoxButtons]::OK, [Windows.Forms.MessageBoxIcon]::Error)
        }
    }

    hidden [void] ResignPSV() {
        if([string]::IsNullOrWhiteSpace($this.PSVPath)) {
            return
        }

        try {
            [PSVResigner]::ResignPSV($this.PSVPath)
            [void] [Windows.Forms.MessageBox]::Show("Save resigned", "Information", [Windows.Forms.MessageBoxButtons]::OK, [Windows.Forms.MessageBoxIcon]::Information)
            $this.PrintPSV()
        }
        catch {
            [void] [Windows.Forms.MessageBox]::Show("Unable to resign PSV: $($_.Exception.Message)", "Error", [Windows.Forms.MessageBoxButtons]::OK, [Windows.Forms.MessageBoxIcon]::Error)
        }
    }
}