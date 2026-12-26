package analysis

import (
	"bufio"
	"context"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	d "piperroot/internal/detection"
	ev "piperroot/internal/evidence"
	"piperroot/internal/filesystem"
	"piperroot/internal/malware"
	"piperroot/internal/sourcecode"
	tl "piperroot/internal/timeline"
)

const assetProbeBytes = 64 << 10

var inlineRaster = regexp.MustCompile(`(?i)\bhref[ \t]*=[ \t]*["']data:image/(?:png|jpeg|gif|webp|bmp|avif|x-icon|vnd\.microsoft\.icon);base64,`)

// Mask raster bytes embedded in SVG while leaving its markup and scripts
// visible to the source rules. The overlap can contain the start of a data URI.
func maskRaster(data []byte, previous int, inRaster bool) bool {
	start := 0
	if inRaster {
		start = previous
	}
	for {
		if !inRaster {
			header := inlineRaster.FindIndex(data[start:])
			if header == nil {
				return false
			}
			start += header[1]
		}
		for start < len(data) {
			ch := data[start]
			if strings.IndexByte(" \t\r\n", ch) < 0 {
				if strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=", ch) < 0 {
					break
				}
				data[start] = ' '
			}
			start++
		}
		if start == len(data) {
			return true
		}
		inRaster = false
	}
}

func contentBufferSize(name string, maxLine int) int {
	if malware.WebAsset(name) {
		return assetProbeBytes
	}
	return min(64<<10, maxLine)
}

func metadataAsset(name string) bool {
	switch path.Ext(name) {
	case ".svg":
		return false
	case ".md", ".markdown", ".po", ".pot", ".mo":
		return true
	case ".txt":
		switch path.Base(name) {
		case "readme.txt", "license.txt", "licence.txt", "changelog.txt":
			return true
		}
	}
	return malware.WebAsset(name)
}

func staticSource(name string) bool {
	if sourcecode.CodeFile(name) {
		return true
	}
	switch path.Ext(name) {
	case ".css", ".html", ".htm", ".svg":
		return true
	case ".txt":
		return filesystem.UploadPath(name) && !logPath(name)
	}
	return false
}

// Read long minified lines in bounded windows. A little overlap preserves
// signatures across read boundaries without indexing the source as events.
func scanSource(ctx context.Context, a ev.Artifact, name string, c *Coverage, eng d.Engine, push func(result) bool, r *bufio.Reader) {
	c.Module, c.ScannedSource = "source", true
	const maxOverlap = 1024
	// Keep the combined window within the encoded-literal inspector's limit.
	if size := 64<<10 - maxOverlap; r.Size() > size {
		r = bufio.NewReaderSize(ev.Reader{Ctx: ctx, R: r}, size)
	}
	overlap := min(maxOverlap, r.Size()/2)
	var tail, window []byte
	svg, inRaster := path.Ext(name) == ".svg", false
	seen := make(map[string]bool)
	for line := 1; ; {
		if err := ctx.Err(); err != nil {
			c.warn("source scan interrupted")
			return
		}
		part, err := r.ReadSlice('\n')
		if len(part) > 0 {
			data := part
			if len(tail) > 0 {
				window = append(window[:0], tail...)
				window = append(window, part...)
				data = window
			}
			if svg {
				inRaster = maskRaster(data, len(tail), inRaster)
			}
			var hits []d.Rule
			for _, rule := range tl.SourceFindings(name, strings.TrimRight(string(data), "\r\n"), eng) {
				if !seen[rule.ID] {
					seen[rule.ID] = true
					hits = append(hits, rule)
				}
			}
			if len(hits) > 0 {
				e := tl.Event{Source: a.Path, SHA256: a.SHA256, Line: line, Module: "source", Action: "source.indicator", Parsed: true, Hits: hits}
				if !push(result{event: &e}) {
					return
				}
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				tail = append(tail[:0], data[max(0, len(data)-overlap):]...)
				continue
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				c.warn(err.Error())
			}
			return
		}
		line++
		tail = tail[:0]
		clear(seen)
	}
}
