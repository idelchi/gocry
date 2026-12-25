package encrypt

import (
	"bufio"
	"bytes"
	"fmt"
	"io"

	"golang.org/x/sync/errgroup"
)

// markedLine identifies the bytes to replace, excluding the final line ending.
type markedLine struct {
	start, end int
	result     []byte
}

// markedLines locates directives without splitting or copying the rest of the input.
func (e *Encryptor) markedLines(data []byte) []markedLine {
	directive := []byte(e.Directives.Encrypt)
	if e.Operation == Decrypt {
		directive = []byte(e.Directives.Decrypt + ": ")
	}

	if !bytes.Contains(data, directive) {
		return nil
	}

	var (
		lines       []markedLine
		offset      int
		includeNext bool
	)

	for raw := range bytes.Lines(data) {
		line := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
		start := offset

		offset += len(raw)

		// A standalone directive in single-worker mode includes the next line
		// and the original separator between the two lines.
		if includeNext {
			lines[len(lines)-1].end = start + len(line)
			includeNext = false

			continue
		}

		if e.Operation == Encrypt {
			includeNext = e.Parallel <= 1 && offset < len(data) && bytes.Equal(bytes.TrimSpace(line), directive)
			if !includeNext && !bytes.HasSuffix(line, directive) {
				continue
			}
		} else if !bytes.HasPrefix(line, directive) {
			continue
		}

		lines = append(lines, markedLine{start: start, end: start + len(line), result: nil})
	}

	return lines
}

// processLine transforms the marked content, leaving line endings to the caller.
func (e *Encryptor) processLine(line []byte) ([]byte, error) {
	if e.Operation == Decrypt {
		return e.decryptData(bytes.TrimPrefix(line, []byte(e.Directives.Decrypt+": ")))
	}

	encrypted, err := e.encryptData(line)
	if err != nil {
		return nil, err
	}

	return fmt.Appendf(nil, "%s: %s", e.Directives.Decrypt, encrypted), nil
}

// processLines processes only marked lines in parallel and writes them in input order.
func (e *Encryptor) processLines(reader io.Reader, writer io.Writer) (bool, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return false, fmt.Errorf("%w: reading error: %w", ErrProcessing, err)
	}

	lines := e.markedLines(data)
	if len(lines) == 0 {
		if _, err := writer.Write(data); err != nil {
			return false, fmt.Errorf("%w: writing error: %w", ErrProcessing, err)
		}

		return false, nil
	}

	var group errgroup.Group

	workers := min(max(1, e.Parallel), len(lines))

	for worker := range workers {
		group.Go(func() error {
			for i := worker; i < len(lines); i += workers {
				line := &lines[i]

				result, err := e.processLine(data[line.start:line.end])
				if err != nil {
					return err
				}

				line.result = result
			}

			return nil
		})
	}

	if err := group.Wait(); err != nil {
		return false, fmt.Errorf("processing marked lines: %w", err)
	}

	// Copy the gaps verbatim, including CRLF, LF and any unterminated final line.
	out := bufio.NewWriter(writer)
	start := 0

	for _, line := range lines {
		if _, err := out.Write(data[start:line.start]); err != nil {
			return false, fmt.Errorf("%w: writing error: %w", ErrProcessing, err)
		}

		if _, err := out.Write(line.result); err != nil {
			return false, fmt.Errorf("%w: writing error: %w", ErrProcessing, err)
		}

		start = line.end
	}

	if _, err := out.Write(data[start:]); err != nil {
		return false, fmt.Errorf("%w: writing error: %w", ErrProcessing, err)
	}

	if err := out.Flush(); err != nil {
		return false, fmt.Errorf("%w: writing error: %w", ErrProcessing, err)
	}

	return true, nil
}
