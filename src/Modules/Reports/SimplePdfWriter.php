<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Reports;

/**
 * Dependency-free PDF 1.4 generator producing standards-compliant, multi-page A4 reports.
 */
final class SimplePdfWriter
{
    private const PAGE_WIDTH = 595;
    private const PAGE_HEIGHT = 842;
    private const MARGIN_LEFT = 46;
    private const START_Y = 790;
    private const BOTTOM_Y = 52;

    /** @var list<string> */
    private array $pages = [];
    private string $currentStream = '';
    private int $y = self::START_Y;

    public function __construct()
    {
        $this->newPage();
    }

    public function addHeading(string $text, int $size = 15): void
    {
        $this->ensureSpace($size + 14);
        $this->y -= 6;
        $this->drawText($text, self::MARGIN_LEFT, $this->y, 'F2', $size);
        $this->y -= ($size + 6);
    }

    public function addSectionTitle(string $text): void
    {
        $this->ensureSpace(28);
        $this->y -= 8;
        $this->drawText($text, self::MARGIN_LEFT, $this->y, 'F2', 12);
        $this->y -= 16;
    }

    public function addParagraph(string $text, bool $monospace = false, int $fontSize = 9): void
    {
        $maxChars = $monospace ? 86 : 96;
        $font = $monospace ? 'F3' : 'F1';
        $lineHeight = $fontSize + 4;

        $paragraphs = preg_split('/\R/', $text) ?: [$text];
        foreach ($paragraphs as $para) {
            $wrapped = wordwrap($para, $maxChars, "\n", true);
            foreach (explode("\n", $wrapped) as $line) {
                $this->ensureSpace($lineHeight + 2);
                $this->drawText($line, self::MARGIN_LEFT, $this->y, $font, $fontSize);
                $this->y -= $lineHeight;
            }
        }
        $this->y -= 4;
    }

    public function addKeyValue(string $label, string $value): void
    {
        $this->addParagraph($label . ': ' . $value, false, 9);
    }

    public function output(): string
    {
        $this->finalizeCurrentPage();

        $objects = [];
        // 1: Catalog, 2: Pages
        $pageObjIds = [];
        $contentObjIds = [];

        $nextId = 6; // 3=Helvetica, 4=Helvetica-Bold, 5=Courier
        foreach ($this->pages as $stream) {
            $contentId = $nextId++;
            $pageId = $nextId++;
            $contentObjIds[$pageId] = [$contentId, $stream];
            $pageObjIds[] = $pageId;
        }

        $kids = implode(' ', array_map(static fn (int $id): string => $id . ' 0 R', $pageObjIds));
        $objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
        $objects[2] = "<< /Type /Pages /Kids [ {$kids} ] /Count " . count($pageObjIds) . " >>";
        $objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
        $objects[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>";
        $objects[5] = "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>";

        foreach ($pageObjIds as $pageId) {
            [$contentId, $stream] = $contentObjIds[$pageId];
            $objects[$contentId] = "<< /Length " . strlen($stream) . " >>\nstream\n" . $stream . "\nendstream";
            $objects[$pageId] = sprintf(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>",
                self::PAGE_WIDTH,
                self::PAGE_HEIGHT,
                $contentId
            );
        }

        ksort($objects);
        $pdf = "%PDF-1.4\n";
        $offsets = [0];
        foreach ($objects as $id => $body) {
            $offsets[$id] = strlen($pdf);
            $pdf .= "{$id} 0 obj\n{$body}\nendobj\n";
        }

        $xrefPos = strlen($pdf);
        $pdf .= "xref\n0 " . (count($objects) + 1) . "\n";
        $pdf .= "0000000000 65535 f \n";
        for ($i = 1, $max = count($objects); $i <= $max; $i++) {
            $pdf .= sprintf("%010d 00000 n \n", $offsets[$i]);
        }

        $pdf .= "trailer\n<< /Size " . (count($objects) + 1) . " /Root 1 0 R >>\n";
        $pdf .= "startxref\n{$xrefPos}\n%%EOF\n";
        return $pdf;
    }

    private function newPage(): void
    {
        if ($this->currentStream !== '') {
            $this->finalizeCurrentPage();
        }
        $this->currentStream = '';
        $this->y = self::START_Y;
    }

    private function finalizeCurrentPage(): void
    {
        if ($this->currentStream !== '') {
            $this->pages[] = $this->currentStream;
            $this->currentStream = '';
        }
    }

    private function ensureSpace(int $needed): void
    {
        if (($this->y - $needed) < self::BOTTOM_Y) {
            $this->newPage();
        }
    }

    private function drawText(string $text, int $x, int $y, string $font, int $size): void
    {
        $ascii = $this->toAscii($text);
        $escaped = str_replace(['\\', '(', ')'], ['\\\\', '\\(', '\\)'], $ascii);
        $this->currentStream .= sprintf("BT /%s %d Tf %d %d Td (%s) Tj ET\n", $font, $size, $x, $y, $escaped);
    }

    private function toAscii(string $text): string
    {
        $clean = preg_replace('/[^\x20-\x7E]/', '?', $text);
        return $clean ?? '';
    }
}
