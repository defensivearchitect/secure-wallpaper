# =============================================================================
#  makeicon.ps1 - premium app icon for the secure wallpaper engine.
#  A glowing isometric cube (the engine mark) on a deep-navy glass tile with a
#  faint neural mesh. Renders at several sizes and packs a PNG-in-ICO (app.ico).
#  Pure generator: the output is image data only (no executable content).
# =============================================================================
Add-Type -AssemblyName System.Drawing

$ico     = (Join-Path (Split-Path $PSScriptRoot -Parent) 'app.ico')
$preview = Join-Path $PSScriptRoot 'icon_preview.png'

function C([int]$a,[int]$r,[int]$g,[int]$b){ [Drawing.Color]::FromArgb($a,$r,$g,$b) }
function P([double]$x,[double]$y){ New-Object Drawing.PointF([single]$x,[single]$y) }

function New-IconBitmap([int]$S){
    $bmp = New-Object Drawing.Bitmap($S,$S,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.InterpolationMode = 'HighQualityBicubic'
    $g.PixelOffsetMode = 'Half'
    $g.Clear([Drawing.Color]::Transparent)

    # ---- rounded tile ----
    $pad = [math]::Max(1.0, $S*0.055)
    $rad = $S*0.22
    $x0=$pad; $y0=$pad; $x1=$S-$pad; $y1=$S-$pad
    $d = $rad*2
    $tile = New-Object Drawing.Drawing2D.GraphicsPath
    $tile.AddArc($x0,$y0,$d,$d,180,90)
    $tile.AddArc($x1-$d,$y0,$d,$d,270,90)
    $tile.AddArc($x1-$d,$y1-$d,$d,$d,0,90)
    $tile.AddArc($x0,$y1-$d,$d,$d,90,90)
    $tile.CloseFigure()

    $rectF = New-Object Drawing.RectangleF([single]$x0,[single]$y0,[single]($x1-$x0),[single]($y1-$y0))
    $bg = New-Object Drawing.Drawing2D.LinearGradientBrush($rectF, (C 255 22 40 74), (C 255 5 11 24), [single]90)
    $g.FillPath($bg,$tile)

    $g.SetClip($tile)

    # radial glow behind the cube
    $cx=$S/2.0; $cy=$S*0.5
    $gr=$S*0.46
    $gp = New-Object Drawing.Drawing2D.GraphicsPath
    $gp.AddEllipse([single]($cx-$gr),[single]($cy-$gr),[single]($gr*2),[single]($gr*2))
    $pgb = New-Object Drawing.Drawing2D.PathGradientBrush($gp)
    $pgb.CenterColor = (C 130 46 104 210)
    $pgb.SurroundColors = @((C 0 8 24 52))
    $pgb.CenterPoint = (P $cx ($cy*0.92))
    $g.FillPath($pgb,$gp)

    # faint neural mesh (larger sizes only)
    if ($S -ge 48){
        $N=7
        $nodes=@()
        for($i=0;$i-lt$N;$i++){
            $fx=(($i*73+17)%101)/100.0
            $fy=(($i*41+7)%101)/100.0
            $nodes += ,(P ($x0+$fx*($x1-$x0)) ($y0+$fy*($y1-$y0)))
        }
        $thr=$S*0.33
        $linePen = New-Object Drawing.Pen((C 42 95 170 235), [single]([math]::Max(1.0,$S/190)))
        for($i=0;$i-lt$N;$i++){ for($j=$i+1;$j-lt$N;$j++){
            $dx=$nodes[$i].X-$nodes[$j].X; $dy=$nodes[$i].Y-$nodes[$j].Y
            $dd=[math]::Sqrt($dx*$dx+$dy*$dy)
            if($dd-lt$thr){ $g.DrawLine($linePen,$nodes[$i],$nodes[$j]) }
        }}
        $ndBrush = New-Object Drawing.SolidBrush((C 70 120 195 245))
        $nr=[math]::Max(1.0,$S/90)
        foreach($n in $nodes){ $g.FillEllipse($ndBrush,[single]($n.X-$nr),[single]($n.Y-$nr),[single]($nr*2),[single]($nr*2)) }
    }

    # ---- isometric cube ----
    $r=$S*0.30; $hx=$r*0.866; $hy=$r*0.5
    $top=P $cx ($cy-$r); $ur=P ($cx+$hx) ($cy-$hy); $lr=P ($cx+$hx) ($cy+$hy)
    $bot=P $cx ($cy+$r); $ll=P ($cx-$hx) ($cy+$hy); $ul=P ($cx-$hx) ($cy-$hy); $ctr=P $cx $cy

    # soft contact shadow under the cube
    $sh = New-Object Drawing.Drawing2D.GraphicsPath
    $sh.AddEllipse([single]($cx-$hx*1.05),[single]($cy+$r*0.70),[single]($hx*2.1),[single]($r*0.7))
    $shb = New-Object Drawing.Drawing2D.PathGradientBrush($sh)
    $shb.CenterColor=(C 120 0 2 8); $shb.SurroundColors=@((C 0 0 0 0))
    $g.FillPath($shb,$sh)

    # hexagon silhouette
    $hex = New-Object Drawing.Drawing2D.GraphicsPath
    $hex.AddLine($top,$ur); $hex.AddLine($ur,$lr); $hex.AddLine($lr,$bot)
    $hex.AddLine($bot,$ll); $hex.AddLine($ll,$ul); $hex.CloseFigure()

    # outer neon glow (expanding strokes)
    for($i=6;$i-ge1;$i--){
        $pw=[single]($i*$S/70.0)
        $pen=New-Object Drawing.Pen((C ([int](7*$i)) 60 160 255), $pw)
        $pen.LineJoin='Round'
        $g.DrawPath($pen,$hex)
    }

    # three faces (3D shading): upper-left lightest, upper-right medium, bottom darkest
    $faceL = New-Object Drawing.Drawing2D.GraphicsPath
    $faceL.AddPolygon(@($top,$ul,$ll,$ctr))
    $faceR = New-Object Drawing.Drawing2D.GraphicsPath
    $faceR.AddPolygon(@($top,$ur,$lr,$ctr))
    $faceB = New-Object Drawing.Drawing2D.GraphicsPath
    $faceB.AddPolygon(@($ctr,$lr,$bot,$ll))
    $bL=New-Object Drawing.Drawing2D.LinearGradientBrush((P $cx ($cy-$r)),(P $cx $cy),(C 235 74 138 238),(C 210 40 92 196))
    $bR=New-Object Drawing.Drawing2D.LinearGradientBrush((P ($cx+$hx) ($cy-$hy)),(P $cx $cy),(C 225 40 90 192),(C 205 26 60 150))
    $bB=New-Object Drawing.Drawing2D.LinearGradientBrush((P $cx $cy),(P $cx ($cy+$r)),(C 225 24 54 140),(C 215 14 32 92))
    $g.FillPath($bL,$faceL); $g.FillPath($bR,$faceR); $g.FillPath($bB,$faceB)

    # edges
    $ew=[single]([math]::Max(1.3,$S/42.0))
    $edge=New-Object Drawing.Pen((C 255 150 212 255), $ew)
    $edge.LineJoin='Round'; $edge.StartCap='Round'; $edge.EndCap='Round'
    $g.DrawPath($edge,$hex)
    $inner=New-Object Drawing.Pen((C 255 120 195 255), [single]($ew*0.85))
    $inner.StartCap='Round'; $inner.EndCap='Round'
    $g.DrawLine($inner,$top,$ctr); $g.DrawLine($inner,$ll,$ctr); $g.DrawLine($inner,$lr,$ctr)

    # bright vertices + center node (larger sizes)
    if ($S -ge 32){
        $vb=New-Object Drawing.SolidBrush((C 255 210 238 255))
        $vr=[math]::Max(1.2,$S/48.0)
        foreach($v in @($top,$ur,$lr,$bot,$ll,$ul)){ $g.FillEllipse($vb,[single]($v.X-$vr),[single]($v.Y-$vr),[single]($vr*2),[single]($vr*2)) }
    }
    $cnr=[math]::Max(1.6,$S/30.0)
    $g.FillEllipse((New-Object Drawing.SolidBrush((C 255 235 248 255))),[single]($ctr.X-$cnr),[single]($ctr.Y-$cnr),[single]($cnr*2),[single]($cnr*2))

    $g.ResetClip()

    # top glass sheen
    $sheen = New-Object Drawing.Drawing2D.GraphicsPath
    $sheen.AddArc([single]$x0,[single]$y0,[single]$d,[single]$d,180,90)
    $sheen.AddArc([single]($x1-$d),[single]$y0,[single]$d,[single]$d,270,90)
    $sheen.AddLine($x1,[single]($y0+$S*0.34),[single]$x0,[single]($y0+$S*0.20))
    $sheen.CloseFigure()
    $g.SetClip($tile)
    $sb=New-Object Drawing.Drawing2D.LinearGradientBrush((P 0 $y0),(P 0 ($y0+$S*0.34)),(C 46 255 255 255),(C 0 255 255 255))
    $g.FillPath($sb,$sheen)
    $g.ResetClip()

    # crisp inner rim
    $rim=New-Object Drawing.Pen((C 95 96 180 255), [single]([math]::Max(1.0,$S/150.0)))
    $g.DrawPath($rim,$tile)

    $g.Dispose()
    return $bmp
}

$sizes = 256,128,64,48,32,16
$blobs = @()
foreach($s in $sizes){
    $b = New-IconBitmap $s
    $ms = New-Object IO.MemoryStream
    $b.Save($ms,[Drawing.Imaging.ImageFormat]::Png)
    $blobs += ,($ms.ToArray())
    if($s -eq 256){ $b.Save($preview,[Drawing.Imaging.ImageFormat]::Png) }
    $b.Dispose(); $ms.Dispose()
}

$fs = [IO.File]::Create($ico)
$bw = New-Object IO.BinaryWriter($fs)
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
$offset = 6 + 16*$sizes.Count
for($i=0;$i-lt$sizes.Count;$i++){
    $s=$sizes[$i]; $len=$blobs[$i].Length
    $wb = if($s -ge 256){0}else{$s}
    $bw.Write([byte]$wb); $bw.Write([byte]$wb); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([uint16]1); $bw.Write([uint16]32)
    $bw.Write([uint32]$len); $bw.Write([uint32]$offset)
    $offset += $len
}
foreach($d in $blobs){ $bw.Write($d) }
$bw.Flush(); $fs.Close()
"app.ico yazildi: $([IO.FileInfo]::new($ico).Length) bytes, $($sizes.Count) boyut"
"onizleme: $preview"

