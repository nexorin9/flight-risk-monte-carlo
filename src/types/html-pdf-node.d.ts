/**
 * Type declarations for html-pdf-node
 */

declare module 'html-pdf-node' {
  export interface PdfOptions {
    path?: string;
    format?: string | [number, number];
    printBackground?: boolean;
    margin?: {
      top?: string;
      bottom?: string;
      left?: string;
      right?: string;
    };
    displayHeaderFooter?: boolean;
    headerTemplate?: string;
    footerTemplate?: string;
  }

  export interface FileObject {
    url?: string;
    content?: string;
  }

  interface HtmlPdfNode {
    generatePdf(file: FileObject, options: PdfOptions): Promise<Buffer>;
    generatePdfs(files: FileObject[], options: PdfOptions): Promise<Buffer[]>;
  }

  const htmlPdfNode: HtmlPdfNode;
  export = htmlPdfNode;
}
