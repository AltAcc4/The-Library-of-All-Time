import java.math.BigInteger;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.spec.IvParameterSpec;

import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;

import java.awt.*;
import java.awt.event.*;
import javax.swing.*;
import javax.swing.text.*;
import javax.swing.plaf.basic.BasicTextAreaUI;


class LibCipher {

    private final byte[] masterKey;
    private final int rounds;
    
    private final BigInteger maxBookCapacity;
    private final BigInteger leftHalfDomain;
    private final BigInteger rightHalfDomain;
    private final int byteLengthPerHalf;
    
    private static final int BOOK_SIZE = 410 * 40 * 80; // 1312000
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!\"#$%&'()*+,-./[\\]^_`:;<=>?@{|}~ ";
    private static final Map<Integer, BigInteger> powerCache = new ConcurrentHashMap<>();

    private final ThreadLocal<MessageDigest> shaHolder = ThreadLocal.withInitial(() -> {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 initialization failed in Cipher.shaHolder");
        }
    });

    // ThreadLocal to reuse the AES Engine per thread for maximum speed
    private final ThreadLocal<Cipher> aesHolder = ThreadLocal.withInitial(() -> {
        try {
            return Cipher.getInstance("AES/CTR/NoPadding");
        } catch (Exception e) {
            throw new RuntimeException("AES/CTR framework initialization failed in Cipher.aesHolder", e);
        }
    });

    public LibCipher(BigInteger maxBookCapacity) {
        String key = "Does the Black Moon howl?";
        
        // hash arbitrary string to derive cryptographically sound 256-bit AES master key
        try {
            MessageDigest sha = shaHolder.get();
            sha.reset();
            this.masterKey = sha.digest(key.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new RuntimeException("Key hash via SHA-256 failed in LibCipher(BigInteger)", e);
        }
        
        this.rounds = 4;
        this.maxBookCapacity = maxBookCapacity;

        int rightLength = BOOK_SIZE / 2;
        int leftLength = BOOK_SIZE - rightLength;

        this.rightHalfDomain = BigInteger.valueOf(95).pow(rightLength);
        this.leftHalfDomain = BigInteger.valueOf(95).pow(leftLength);
        
        // precompute physical byte depth required to safely mask half block
        this.byteLengthPerHalf = (leftHalfDomain.bitLength() + 7) / 8;
    }

    public BigInteger encrypt(BigInteger bookID) {
        if (bookID.signum() < 0 || bookID.compareTo(maxBookCapacity) >= 0) {
            throw new IllegalArgumentException("Invalid bookID in LibCipher.encrypt(>BigInteger)");
        }

        BigInteger[] split = bookID.divideAndRemainder(rightHalfDomain);
        BigInteger left = split[0];
        BigInteger right = split[1];

        for (int i = 0; i < rounds; i++) {
            BigInteger nextLeft = right;
            BigInteger roundHash = roundFunction(right, i, leftHalfDomain);
            
            BigInteger nextRight = left.add(roundHash).mod(leftHalfDomain);

            left = nextLeft;
            right = nextRight;
        }

        return left.multiply(rightHalfDomain).add(right);
    }

    public BigInteger decrypt(BigInteger scrambledID) {
        if (scrambledID.signum() < 0 || scrambledID.compareTo(maxBookCapacity) >= 0) {
            throw new IllegalArgumentException("Invalid scrambledID in LibCipher.decrypt(>BigInteger)");
        }

        BigInteger[] split = scrambledID.divideAndRemainder(rightHalfDomain);
        BigInteger left = split[0];
        BigInteger right = split[1];

        for (int i = rounds - 1; i >= 0; i--) {
            BigInteger nextRight = left;
            BigInteger roundHash = roundFunction(left, i, leftHalfDomain);
            
            BigInteger nextLeft = right.subtract(roundHash).mod(leftHalfDomain);
            if (nextLeft.signum() < 0) {
                nextLeft = nextLeft.add(leftHalfDomain);
            }

            left = nextLeft;
            right = nextRight;
        }

        return left.multiply(rightHalfDomain).add(right);
    }

    // high-entropy PRF built on AES-CTR stream expansion generates a fully dynamic mask scaled exactly to number of bits in the half-block domain
    private BigInteger roundFunction(BigInteger half, int round, BigInteger modulusBound) {
        try {
            javax.crypto.Cipher aesCtr = aesHolder.get();
            
            // uniquely seed round key by mixing the master key with internal half-block state
            MessageDigest sha = shaHolder.get();
            sha.reset();
            sha.update(masterKey);
            sha.update(half.toByteArray());
            byte[] roundKeyBytes = sha.digest();
            SecretKeySpec roundKey = new SecretKeySpec(roundKeyBytes, "AES");

            // use round index directly as unique IV/Counter value
            byte[] iv = new byte[16];
            ByteBuffer.wrap(iv).putInt(0, round);
            IvParameterSpec ivSpec = new IvParameterSpec(iv);

            // initialize stream LibCipher
            aesCtr.init(javax.crypto.Cipher.ENCRYPT_MODE, roundKey, ivSpec);

            // stream-extract pure high-entropy pseudorandom bytes to fit block size
            byte[] blankStreamInput = new byte[byteLengthPerHalf];
            byte[] extendedRandomBytes = aesCtr.doFinal(blankStreamInput);

            // build BigInteger block and safely bind to modulus limits
            BigInteger hashBigInt = new BigInteger(1, extendedRandomBytes);
            return hashBigInt.mod(modulusBound);

        } catch (Exception e) {
            throw new RuntimeException("Stream LibCipher generation failure in LibCipher.roundFunction(BigInteger, int, BigInteger)", e);
        }
    }

    public static String toText(BigInteger scrambledID) {
        char[] text = new char[BOOK_SIZE];
        char[] alphabetArr = ALPHABET.toCharArray();
        
        if (scrambledID == null || scrambledID.signum() <= 0) {
            throw new IllegalArgumentException("Invalid scrambledID in LibCipher.toText(>BigInteger)");
        }

        toBase95(scrambledID, text, 0, BOOK_SIZE, alphabetArr);
        return new String(text);
    }

    private static void toBase95(BigInteger value, char[] target, int offset, int length, char[] alphabet) {
        // compute last 5 if small enough
         if (length <= 5) {
            long val = value.longValue();
            for (int i = length - 1; i >= 0; i--) {
                target[offset + i] = alphabet[(int) (val % 95)];
                val /= 95;
            }
            return;
        }
    
        int halfLength = length / 2;
        int leftLength = length - halfLength;
    
        // fetch power of 95
        BigInteger splitBase = powerCache.computeIfAbsent(halfLength, k -> BigInteger.valueOf(95).pow(k));

        // check for A's
        if (value.compareTo(splitBase) < 0) {
            java.util.Arrays.fill(target, offset, offset + leftLength, alphabet[0]);
            toBase95(value, target, offset + leftLength, halfLength, alphabet);
        } else {
            BigInteger[] parts = value.divideAndRemainder(splitBase);
            // note: wrap in forkjoin if needed
            toBase95(parts[0], target, offset, leftLength, alphabet);
            toBase95(parts[1], target, offset + leftLength, halfLength, alphabet);
        }
    }

    public static BigInteger toBase95(String text) {
        if (text == null || text.isEmpty()) {
            throw new IllegalArgumentException("Invalid text in LibCipher.toScrambledID(>String)");
        }

        // split if length is over 1250
        if (text.length() > 1250) {
            int mid = text.length() / 2;
            String firstHalf = text.substring(0, mid);
            String secondHalf = text.substring(mid);

            BigInteger firstValue = toBase95(firstHalf);
            BigInteger secondValue = toBase95(secondHalf);

            // Shift the first half up by 95^(length of second half) and add the second half
            BigInteger base = BigInteger.valueOf(95);
            return firstValue.multiply(base.pow(secondHalf.length())).add(secondValue);
        }

        int chunk = 1;
        for (int i = 2; i < 10; i++) {
            if (text.length() % i == 0) {
                chunk = i;
            }
        }

        BigInteger result = BigInteger.ZERO;
        BigInteger base = BigInteger.valueOf(95);

        BigInteger[] numbers = new BigInteger[95];
        for (int i = 0; i < 95; i++) {
            numbers[i] = BigInteger.valueOf(i);
        }

        for (int i = 0; i < text.length(); i += chunk) {
            char[] chars = text.substring(i, i + chunk).toCharArray();
            BigInteger add = BigInteger.ZERO;

            // get value of chunk
            for (int j = 0; j < chunk; j++) {
                int index = ALPHABET.indexOf(chars[j]);
                if (index == -1) {
                    throw new IllegalArgumentException("Character '" + chars[j] + "' not found in LibCipher.ALPHABET in LibCipher.toBase95(String)");
                }
                add = add.multiply(base).add(numbers[index]);
            }

            // shift value up by chunk base positions and add value of chunk
            result = result.multiply(base.pow(chunk)).add(add);
        }

        return result;
    }
}




class Core {

    private static final BigInteger BOOKS_PER_SECTION = BigInteger.valueOf(65536);
    private static final BigInteger SECTIONS_PER_SHELF = BigInteger.valueOf(1048576);
    private static final BigInteger BOOKS_PER_SHELF = BOOKS_PER_SECTION.multiply(SECTIONS_PER_SHELF); // 68719476736

    // calculates unique BigInteger BookID from physical coordinates
    public static BigInteger bookID(BigInteger shelfID, int sectionID, int bookIndexSection) {

        // prevent invalid coordinates
        if (shelfID == null || shelfID.signum() < 0) {
            throw new IllegalArgumentException("Invalid shelf in Core.bookID(>BigInteger, int, int)");
        }
        if (sectionID < 0 || sectionID >= SECTIONS_PER_SHELF.intValue()) {
            throw new IllegalArgumentException("Invalid sectionID in Core.bookID(BigInteger, >int, int)");
        }
        if (bookIndexSection < 0 || bookIndexSection >= BOOKS_PER_SECTION.intValue()) {
            throw new IllegalArgumentException("Invalid index in Core.bookID(BigInteger, int, >int)");
        }

        BigInteger shelfOffset = shelfID.multiply(BOOKS_PER_SHELF);
        BigInteger sectionOffset = BigInteger.valueOf(sectionID).multiply(BOOKS_PER_SECTION);
        BigInteger bookOffset = BigInteger.valueOf(bookIndexSection);

        return shelfOffset.add(sectionOffset).add(bookOffset);
    }

    public static BigInteger[] bookLoc(BigInteger bookID) {
        if (bookID == null || bookID.signum() < 0) {
            throw new IllegalArgumentException("Invalid bookID");
        }

        BigInteger[] rtrn = new BigInteger[3];

        // separate shelf
        BigInteger[] shelfSplit = bookID.divideAndRemainder(BOOKS_PER_SHELF);
        rtrn[0] = shelfSplit[0]; // shelfID

        // separate section and index from remainder
        BigInteger[] sectionSplit = shelfSplit[1].divideAndRemainder(BOOKS_PER_SECTION);
        rtrn[1] = sectionSplit[0]; // sectionID
        rtrn[2] = sectionSplit[1]; // bookIndexSection

        // validation checks
        if (rtrn[0] == null || rtrn[0].signum() < 0) {
            throw new IllegalArgumentException("Invalid bookID.shelf in Core.bookLoc(>BigInteger)");
        }
        if (rtrn[1].intValue() < 0 || rtrn[1].intValue() >= SECTIONS_PER_SHELF.intValue()) {
            throw new IllegalArgumentException("Invalid bookID.section in Core.bookLoc(>BigInteger)");
        }
        if (rtrn[2].intValue() < 0 || rtrn[2].intValue() >= BOOKS_PER_SECTION.intValue()) {
            throw new IllegalArgumentException("Invalid bookID.index in Core.bookLoc(>BigInteger)");
        }

        return rtrn;
    }
}

class Amount {
    public static final BigInteger BOOK_AMOUNT;
    static {
        BigInteger base = new BigInteger("95");
        BOOK_AMOUNT = base.pow(1312000);
    }
}

class Book {
    // 410 pages of 40 lines each of 80 characters each
    // uses key to determine contents

    public BigInteger bookID;
    private String text;
    private int page;

    public Book(BigInteger bookID, LibCipher LibCipher) {
        text = LibCipher.toText(LibCipher.encrypt(bookID));
        page = 1;
    }
    
    public Book(BigInteger bookID, LibCipher LibCipher, String command) {
        this.bookID = bookID;
        if (command.equalsIgnoreCase("standard")) {
            text = LibCipher.toText(LibCipher.encrypt(bookID));
        } else if (command.equalsIgnoreCase("encrypted")) {
            text = LibCipher.toText(bookID);
        }
        page = 1;
    }

    public String read() {
        StringBuilder rtrn = new StringBuilder();
        
        // get text of page (each page has 3200 characters)
        for (int i = 0; i < 40; i++) {
            int pageStart = (page - 1) * 3200;
            int lineStart = i * 80;
            rtrn.append(text.substring(pageStart + lineStart, pageStart + lineStart + 80) + (i != 39 ? "\n" : ""));
        }
        
        return rtrn.toString();
    }

    public void flipForward() {
        page += (page == 410) ? 0 : 1;
    }

    public void flipBackward() {
        page -= (page == 1) ? 0 : 1;
    }

    public void setPage(int page) {
        if (page > 410) {
            this.page = 410;
        } else if (page < 1) {
            this.page = 1;
        } else {
            this.page = page;
        }
    }

    public int page() {
        return page;
    }

    public int pageOf(String str) {
        int index = text.indexOf(str);
        if (index == -1) {
            return -1;
        }
        return (index / 3200) + 1;
    }
    public int indexOf(String str) {
        return text.indexOf(str);
    }

    public String text() {
        return text;
    }
}

class CustomButton extends JButton {
    private static final int CORNER_RADIUS = 20;

    private Color base, hover, top;

    public CustomButton(String text, int setupCase) {
        super(text);

        // colors
        if (setupCase < 2) {
            top = Color.BLACK;
        }
        if (setupCase < 1) {
            base = new Color(208, 208, 208);
            hover = new Color(192, 192, 192);
        }
        
        // styling
        setContentAreaFilled(false);
        setFocusPainted(false);
        setBorderPainted(false);
        setOpaque(true);

        // appearance
        setBackground(base);
        setForeground(top);
        setCursor(new Cursor(Cursor.HAND_CURSOR));
        setMargin(new Insets(10, 20, 10, 20));

        // hover effect
        addMouseListener(new MouseAdapter() {
            @Override
            public void mouseEntered(MouseEvent e) {
                setBackground(hover);
            }

            @Override
            public void mouseExited(MouseEvent e) {
                setBackground(base);
            }
        });
    }

    public CustomButton(String text) {
        this(text, 0);
    }

    public CustomButton(String text, Color base, Color hover) {
        this(text, 1);

        this.base = base;
        this.hover = hover;
    }

    public CustomButton(String text, Color base, Color hover, Color top) {
        this(text, 2);

        this.base = base;
        this.hover = hover;
        this.top = top;
    }
}

class FastTextArea extends JTextArea {
    private int maxColumns = Integer.MAX_VALUE;

    public FastTextArea() {
        this(0);
    }

    public FastTextArea(int maxColumns) {
        super();
        setFont(new Font(Font.MONOSPACED, Font.PLAIN, 14));
        setLineWrap(false);
        setEditable(true);

        if (maxColumns > 0) {
            this.maxColumns = maxColumns;
            setColumns(maxColumns);
            installAutoWrapFilter(maxColumns);
        }
    }

    @Override
    public void setDocument(Document doc) {
        super.setDocument(doc);
        if (maxColumns > 0 && maxColumns < Integer.MAX_VALUE && doc instanceof AbstractDocument) {
            installAutoWrapFilter(maxColumns);
        }
    }

    @Override
    public void updateUI() {
        setUI(new BasicTextAreaUI() {
            @Override
            public View create(Element elem) {
                return new VirtualizedPlainView(elem);
            }
        });
    }

    private void installAutoWrapFilter(int limit) {
        ((AbstractDocument) getDocument()).setDocumentFilter(new DocumentFilter() {
            @Override
            public void insertString(FilterBypass fb, int offset, String string, AttributeSet attr)
                    throws BadLocationException {
                replace(fb, offset, 0, string, attr);
            }

            @Override
            public void replace(FilterBypass fb, int offset, int length, String text, AttributeSet attrs) throws BadLocationException {
                if (text == null || text.isEmpty()) {
                    super.replace(fb, offset, length, text, attrs);
                    return;
                }

                Document doc = fb.getDocument();
                Element root = doc.getDefaultRootElement();

                int startLine = root.getElementIndex(offset);
                int endLine = root.getElementIndex(offset + length);
                int lineStartOffset = root.getElement(startLine).getStartOffset();
                int lineEndOffset = Math.max(offset + length, root.getElement(endLine).getEndOffset() - 1);

                // get text before and after edit
                String prefix = doc.getText(lineStartOffset, offset - lineStartOffset);
                String suffix = doc.getText(offset + length, lineEndOffset - (offset + length));

                // substitute and replace text
                String combined = prefix + text + suffix;
                String wrapped = wrapText(combined, limit);
                super.replace(fb, lineStartOffset, lineEndOffset - lineStartOffset, wrapped, attrs);

                // set carpet position
                int newCaretPos = lineStartOffset + wrapText(prefix + text, limit).length();
                setCaretPosition(Math.min(newCaretPos, doc.getLength()));
            }

            private String wrapText(String input, int maxCols) {
                StringBuilder out = new StringBuilder(input.length() + (input.length() / maxCols) + 16);
                int col = 0;

                for (int i = 0; i < input.length(); i++) {
                    char c = input.charAt(i);
                    if (c == '\n') {
                        out.append('\n');
                        col = 0;
                    } else if (c == '\r') {
                        // normalize CRLF to LF
                        continue;
                    } else {
                        if (col >= maxCols) {
                            out.append('\n');
                            col = 0;
                        }
                        out.append(c);
                        col++;
                    }
                }
                return out.toString();
            }
        });
    }

    private static class VirtualizedPlainView extends PlainView {
        private int cachedMaxLineLength = 80;

        public VirtualizedPlainView(Element elem) {
            super(elem);
        }

        @Override
        public void paint(Graphics g, Shape a) {
            Rectangle alloc = (a instanceof Rectangle) ? (Rectangle) a : a.getBounds();
            Rectangle clip = g.getClipBounds();
            if (clip == null) {
                clip = alloc;
            }

            JTextComponent host = (JTextComponent) getContainer();
            FontMetrics fm = host.getFontMetrics(host.getFont());
            int lineHeight = fm.getHeight();
            int charWidth = fm.charWidth('m');
            if (lineHeight <= 0) return;

            // paint background
            g.setColor(host.getBackground());
            g.fillRect(clip.x, clip.y, clip.width, clip.height);

            Element root = getElement();
            int totalLines = root.getElementCount();

            // calculate visible lines
            int firstLine = Math.max(0, (clip.y - alloc.y) / lineHeight);
            int lastLine = Math.min(totalLines - 1, (clip.y + clip.height - alloc.y) / lineHeight + 1);

            int selStart = host.getSelectionStart();
            int selEnd = host.getSelectionEnd();
            Color selColor = host.getSelectionColor();
            Color textColor = host.getForeground();

            // draw visible lines
            for (int i = firstLine; i <= lastLine; i++) {
                Element lineElem = root.getElement(i);
                int p0 = lineElem.getStartOffset();
                int p1 = lineElem.getEndOffset() - 1;
                if (p1 < p0) p1 = p0;

                int y = alloc.y + (i * lineHeight);
                int baseline = y + fm.getAscent();

                // draw selection highlight
                if (selStart < selEnd && selEnd > p0 && selStart <= p1) {
                    int s0 = Math.max(p0, selStart);
                    int s1 = Math.min(p1, selEnd);
                    int x0 = alloc.x + (s0 - p0) * charWidth;
                    int x1 = alloc.x + (s1 - p0) * charWidth;
                    if (selEnd > p1) x1 += charWidth;

                    g.setColor(selColor);
                    g.fillRect(x0, y, Math.max(2, x1 - x0), lineHeight);
                }

                // draw horizontal slice
                try {
                    int lineLen = p1 - p0;
                    if (lineLen > cachedMaxLineLength) {
                        cachedMaxLineLength = lineLen;
                    }

                    int firstCol = Math.max(0, (clip.x - alloc.x) / charWidth);
                    int lastCol = Math.min(lineLen, (clip.x + clip.width - alloc.x) / charWidth + 2);

                    if (firstCol < lastCol) {
                        String text = getDocument().getText(p0 + firstCol, lastCol - firstCol);
                        int drawX = alloc.x + (firstCol * charWidth);

                        g.setColor(textColor);
                        g.drawString(text, drawX, baseline);
                    }
                } catch (BadLocationException e) {}
            }

            // paint caret
            Caret caret = host.getCaret();
            if (caret != null) {
                caret.paint(g);
            }
        }

        @Override
        public float getPreferredSpan(int axis) {
            Container c = getContainer();
            if (c == null) return 100;
            FontMetrics fm = c.getFontMetrics(c.getFont());

            if (axis == View.Y_AXIS) {
                return Math.max(fm.getHeight(), getElement().getElementCount() * fm.getHeight());
            } else {
                FastTextArea area = (FastTextArea) c;
                int cols = (area.maxColumns < Integer.MAX_VALUE) ? area.maxColumns : (cachedMaxLineLength + 5);
                return Math.max(200, (cols + 2) * fm.charWidth('m'));
            }
        }
    }
}

class Screen extends JPanel implements ActionListener, Runnable {

    private Core core;
    private LibCipher LibCipher;

    private static final int WIDTH = 880;
    private static final int HEIGHT = 500;

    private FastTextArea page;
    private JScrollPane pane;
    private Book currentBook;

    private CustomButton search, id;
    private CustomButton findRand, findBlank, findBook;
    private String findText;

    private FastTextArea shelfI, sectionI, indexI, pageI, findI, idI;
    private JScrollPane shelfPane, sectionPane, indexPane, pagePane, findPane, idPane;
    private CustomButton shelfT, sectionT, indexT, pageT, findT, backT, idT;

    private CustomButton forward, back;
    private CustomButton backward, front;
    private CustomButton pageRand;
    private CustomButton copy, paste, clear;

    private boolean inMenu, inShelf, inID;
    private Font c12, c20;
    public String loadString;
    private Runnable findAlg, searchAlg, idAlg, findBookAlg;

    public Screen(Core core, LibCipher LibCipher) {
        this.setLayout(null);
        this.core = core;
        this.LibCipher = LibCipher;

        // misc.
        c12 = new Font("Courier", Font.PLAIN, 12);
        c20 = new Font("Courier", Font.PLAIN, 20);
        currentBook = new Book(core.bookID(BigInteger.ZERO, 0, 0), LibCipher);
        loadString = "";
        inMenu = false;
        inShelf = false;
        inID = false;

        // PAGE
        page = new FastTextArea(80);
        page.setEditable(false);
        page.setFont(c12);
        pane = new JScrollPane(page, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        pane.setBounds(300, 30, 580, 445);
        this.add(pane);
        page.setCaretPosition(0);

        // INPUTS
        shelfI = new FastTextArea(80);
        shelfI.setFont(c12);
        shelfI.setLineWrap(true);
        shelfI.setWrapStyleWord(true);
        shelfPane = new JScrollPane(shelfI, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        shelfPane.setBounds(300, 30, 580, 445);
        this.add(shelfPane);
        shelfI.setCaretPosition(0);
        shelfI.setVisible(false);
        shelfPane.setVisible(false);

        sectionI = new FastTextArea(80);
        sectionI.setFont(c12);
        sectionI.setLineWrap(true);
        sectionI.setWrapStyleWord(true);
        sectionPane = new JScrollPane(sectionI, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        sectionPane.setBounds(300, 30, 580, 445);
        this.add(sectionPane);
        sectionI.setCaretPosition(0);
        sectionI.setVisible(false);
        sectionPane.setVisible(false);

        indexI = new FastTextArea(80);
        indexI.setFont(c12);
        indexI.setLineWrap(true);
        indexI.setWrapStyleWord(true);
        indexPane = new JScrollPane(indexI, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        indexPane.setBounds(300, 30, 580, 445);
        this.add(indexPane);
        indexI.setCaretPosition(0);
        indexI.setVisible(false);
        indexPane.setVisible(false);

        pageI = new FastTextArea(80);
        pageI.setFont(c12);
        pageI.setLineWrap(true);
        pageI.setWrapStyleWord(true);
        pagePane = new JScrollPane(pageI, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        pagePane.setBounds(300, 30, 580, 445);
        this.add(pagePane);
        pageI.setCaretPosition(0);
        pageI.setVisible(false);
        pagePane.setVisible(false);

        findI = new FastTextArea(80);
        findI.setFont(c12);
        findI.setLineWrap(true);
        findI.setWrapStyleWord(true);
        findPane = new JScrollPane(findI, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        findPane.setBounds(300, 30, 580, 445);
        this.add(findPane);
        findI.setCaretPosition(0);
        findI.setVisible(false);
        findPane.setVisible(false);

        idI = new FastTextArea(80);
        idI.setFont(c12);
        idI.setLineWrap(true);
        idI.setWrapStyleWord(true);
        idPane = new JScrollPane(idI, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        idPane.setBounds(300, 30, 580, 445);
        this.add(idPane);
        idI.setCaretPosition(0);
        idI.setVisible(false);
        idPane.setVisible(false);

        // TOGGLES
        shelfT = new CustomButton("Shelf");
        shelfT.setBounds(25, 30, 99, 30);
        shelfT.addActionListener(this);
        this.add(shelfT);
        sectionT = new CustomButton("Section");
        sectionT.setBounds(25, 70, 99, 30);
        sectionT.addActionListener(this);
        this.add(sectionT);
        indexT = new CustomButton("Index");
        indexT.setBounds(25, 110, 99, 30);
        indexT.addActionListener(this);
        this.add(indexT);
        pageT = new CustomButton("Page");
        pageT.setBounds(25, 150, 99, 30);
        pageT.addActionListener(this);
        this.add(pageT);
        findT = new CustomButton("Find");
        findT.setBounds(25, 190, 100, 30);
        findT.addActionListener(this);
        this.add(findT);
        idT = new CustomButton("ID");
        idT.setBounds(25, 230, 100, 30);
        idT.addActionListener(this);
        this.add(idT);
        findT.setVisible(true);
        backT = new CustomButton("Back");
        backT.setBounds(25, 310, 100, 30);
        backT.addActionListener(this);
        this.add(backT);
        backT.setVisible(false);

        // ACTION
        search = new CustomButton("Search");
        search.setBounds(25, 270, 99, 30);
        search.addActionListener(this);
        this.add(search);
        search.setVisible(true);
        id = new CustomButton("Locate");
        id.setBounds(160, 30, 100, 30);
        id.addActionListener(this);
        this.add(id);
        id.setVisible(false);

        copy = new CustomButton("Copy");
        copy.setBounds(160, 30, 99, 30);
        copy.addActionListener(this);
        this.add(copy);
        copy.setVisible(false);
        paste = new CustomButton("Paste");
        paste.setBounds(160, 70, 99, 30);
        paste.addActionListener(this);
        this.add(paste);
        paste.setVisible(false);
        clear = new CustomButton("Clear");
        clear.setBounds(160, 110, 99, 30);
        clear.addActionListener(this);
        this.add(clear);
        clear.setVisible(false);

        findRand = new CustomButton("Find (Random)");
        findRand.setBounds(135, 30, 155, 30);
        findRand.addActionListener(this);
        this.add(findRand);
        findRand.setVisible(false);
        findBlank = new CustomButton("Find (Blank)");
        findBlank.setBounds(135, 70, 155, 30);
        findBlank.addActionListener(this);
        this.add(findBlank);
        findBlank.setVisible(false);
        findBook = new CustomButton("Find (In Book)");
        findBook.setBounds(135, 110, 155, 30);
        findBook.addActionListener(this);
        this.add(findBook);
        findBook.setVisible(false);

        // NAVIGATION
        forward = new CustomButton(">");
        forward.setBounds(145, 30, 70, 30);
        forward.addActionListener(this);
        this.add(forward);
        back = new CustomButton(">>");
        back.setBounds(145, 70, 70, 30);
        back.addActionListener(this);
        this.add(back);

        backward = new CustomButton("<");
        backward.setBounds(215, 30, 70, 30);
        backward.addActionListener(this);
        this.add(backward);
        front = new CustomButton("<<");
        front.setBounds(215, 70, 70, 30);
        front.addActionListener(this);
        this.add(front);

        pageRand = new CustomButton("Random");
        pageRand.setBounds(145, 110, 140, 30);
        pageRand.addActionListener(this);
        this.add(pageRand);

        // MISC.
        shelfI.setText("Maximum: ~ 3.412 * 10^2,594,762");
        sectionI.setText("Maximum: 1048576");
        indexI.setText("Maximum: 65536");
        idI.setText("Maximum: ~ 2.345 * 10^2594774");

        // ALGORITHMS
        findAlg = () -> {
            // get and (if needed) correct page
            loadString(1, 1);
            int pageSet = -1;
            if (pageI.getText().equals("") || pageI.getText().equals("Page")) {
                pageSet = 1;
            } else {
                pageSet = Integer.parseInt(pageI.getText());
            }
            if (pageSet < 1) {
                pageSet = 1;
            } else if (pageSet > 410) {
                pageSet = 410;
            }

            // check for valid length
            loadString(1, 2);
            if (findText.length() > 3200) {
                throw new IllegalArgumentException("Screen.findAlg.findText.length() is too large (>3200)");
            }

            // get encrypted base-95 of string
            loadString(1, 3);
            BigInteger encryptedBase95 = LibCipher.encrypt(LibCipher.toBase95(findText));
            
            // get text of encrypted base-95 number
            loadString(1, 4);
            String text = LibCipher.toText(encryptedBase95);

            // replace text at location with text to find
            loadString(1, 5);
            int location = encryptedBase95.mod(BigInteger.valueOf(10000)).mod(BigInteger.valueOf(3200 - (findText.length() - 1))).intValue();
            text = text.substring(0, (3200 * (pageSet - 1)) + location) + findText + text.substring((3200 * (pageSet - 1)) + location + findText.length());

            // run text through toBase95(String)
            loadString(1, 6);
            BigInteger newBookID = LibCipher.decrypt(LibCipher.toBase95(text));

            // set book
            loadString(1, 7);
            currentBook = new Book(newBookID, LibCipher);

            // get parts and save to respective slots
            loadString(1, 8);
            BigInteger[] bookIDParts = core.bookLoc(newBookID);
            shelfI.setText(bookIDParts[0].toString());
            sectionI.setText(bookIDParts[1].toString());
            indexI.setText(bookIDParts[2].toString());
            idI.setText(newBookID.toString());
            
            // set page
            loadString(1, 9);
            currentBook.setPage(pageSet);
            updatePage();
            page.setCaretPosition(currentBook.indexOf(findText) % 3200);
            
            loadString(1, -1);
        };

        searchAlg = () -> {
            // get shelf in sections of 10000
            loadString(2, 1);
            BigInteger shelfNum = BigInteger.ZERO;
            int length = shelfI.getDocument().getLength();
            int current = 0;
            String shelfITxt = "";
            while (current != length) {
                try {
                    if (length - current < 100000) {
                        BigInteger shelfPart = new BigInteger(shelfI.getText(current, length - current));
                        shelfNum = shelfNum.multiply(BigInteger.TEN.pow(length - current)).add(shelfPart);
                        current += length - current;
                    } else {
                        BigInteger shelfPart = new BigInteger(shelfI.getText(current, 100000));
                        shelfNum = shelfNum.multiply(BigInteger.TEN.pow(100000)).add(shelfPart);
                        current += 100000;
                    }
                } catch (Exception e) {
                    throw new IllegalArgumentException("Bad Location in Screen.searchAlg");
                }
            }

            // get section and index
            loadString(2, 2);
            int sectionNum = Integer.parseInt(sectionI.getText());
            loadString(2, 3);
            int bookIndex = Integer.parseInt(indexI.getText());

            // set book and bookID
            loadString(2, 4);
            BigInteger bookID = core.bookID(shelfNum, sectionNum, bookIndex);
            currentBook = new Book(bookID, LibCipher);
            idI.setText(bookID.toString());

            // set page
            loadString(2, 5);
            int page = -1;
            if (pageI.getText().equals("") || pageI.getText().equals("Page")) {
                page = 1;
            } else {
                page = Integer.parseInt(pageI.getText());
            }
            if (page < 1) {
                page = 1;
            } else if (page > 410) {
                page = 410;
            }
            currentBook.setPage(page);
            updatePage();
            
            loadString(2, -1);
        };

        idAlg = () -> {
            // get id in sections of 10000
            loadString(3, 1);
            BigInteger bookID = BigInteger.ZERO;
            int length = idI.getDocument().getLength();
            int current = 0;
            String idITxt = "";
            while (current != length) {
                try {
                    if (length - current < 100000) {
                        BigInteger idPart = new BigInteger(idI.getText(current, length - current));
                        bookID = bookID.multiply(BigInteger.TEN.pow(length - current)).add(idPart);
                        current += length - current;
                    } else {
                        BigInteger idPart = new BigInteger(idI.getText(current, 100000));
                        bookID = bookID.multiply(BigInteger.TEN.pow(100000)).add(idPart);
                        current += 100000;
                    }
                } catch (Exception e) {
                    throw new IllegalArgumentException("Bad Location in Screen.findAlg");
                }
            }

            // make book
            loadString(3, 2);
            currentBook = new Book(bookID, LibCipher);

            // make parts
            loadString(3, 3);
            BigInteger[] bookIDParts = core.bookLoc(bookID);
            shelfI.setText(bookIDParts[0].toString());
            sectionI.setText(bookIDParts[1].toString());
            indexI.setText(bookIDParts[2].toString());

            // set page
            loadString(3, 4);
            int page = -1;
            if (pageI.getText().equals("") || pageI.getText().equals("Page")) {
                page = 1;
            } else {
                page = Integer.parseInt(pageI.getText());
            }
            if (page < 1) {
                page = 1;
            } else if (page > 410) {
                page = 410;
            }
            currentBook.setPage(page);
            updatePage();
            
            loadString(3, -1);
        };

        findBookAlg = () -> {
            // get index and page of string
            loadString(4, 1);
            int index = currentBook.indexOf(findText);
            if (index == -1) {
                loadString(4, 0);
                return;
            }

            // set page and caret position
            loadString(4, 2);
            currentBook.setPage(currentBook.pageOf(findText));
            updatePage();
            page.setCaretPosition(index % 3200);

            // set line and char
            loadString(4, 3);
            int line = (index % 3200) / 80 + 1;
            int character = (index % 3200) % 80 + 1;
            findI.setText("Line: " + line + "    Character: " + character);

            loadString(4, -1);
        };

        updatePage();
    }
    
    @Override
  	public Dimension getPreferredSize() {
  		return new Dimension(WIDTH, HEIGHT);
  	}
    
    @Override
  	public void paintComponent(Graphics g) {
        super.paintComponent(g);

        g.drawString(loadString, 25, 400);

        if (!inMenu) {
            // draw page #
            g.setFont(c20);
            int pgX = (WIDTH - ((880 - 300) / 2)) - (7 * 7); // page midpoint - (char length * mid # char)
            g.drawString("Page " + currentBook.page(), pgX, 20);

            // draw line indicators
            g.drawLine(336, 480, 336, 485);
            g.drawLine(371, 480, 371, 490);
            g.drawLine(406, 480, 406, 485);
            g.drawLine(441, 480, 441, 495);
            g.drawLine(476, 480, 476, 485);
            g.drawLine(511, 480, 511, 490);
            g.drawLine(546, 480, 546, 485);
            g.drawLine(581, 480, 581, 495);
            g.drawLine(616, 480, 616, 485);
            g.drawLine(651, 480, 651, 490);
            g.drawLine(686, 480, 686, 485);
            g.drawLine(721, 480, 721, 495);
            g.drawLine(756, 480, 756, 485);
            g.drawLine(791, 480, 791, 490);
            g.drawLine(826, 480, 826, 485);
        }

        g.setFont(c12);
    }

    @Override
    public void actionPerformed(ActionEvent e) {
        if (e.getSource() == forward) {
            currentBook.flipForward();
            updatePage();
            repaint();
        } else if (e.getSource() == backward) {
            currentBook.flipBackward();
            updatePage();
            repaint();
        }

        else if (e.getSource() == front) {
            currentBook.setPage(1);
            updatePage();
            repaint();
        } else if (e.getSource() == back) {
            currentBook.setPage(410);
            updatePage();
            repaint();
        }

        else if (e.getSource() == pageRand) {
            currentBook.setPage((int)(Math.random() * 410) + 1);
            updatePage();
            repaint();
        }

        else if (e.getSource() == search) {
            Thread searchThread = new Thread(searchAlg);
            searchThread.start();
        } else if (e.getSource() == id) {
            Thread idThread = new Thread(idAlg);
            idThread.start();
        }

        else if (e.getSource() == findRand) {
            findText = findI.getText();  
            Thread findThread = new Thread(findAlg);
            findThread.start();
        } else if (e.getSource() == findBlank) {
            StringBuilder findTxt = new StringBuilder();
            findTxt.append(findI.getText());
            for (int i = findTxt.length(); i < 3200; i++) {
                findTxt.append(" ");
            }
            findText = findTxt.toString();

            Thread findThread = new Thread(findAlg);
            findThread.start();
        } else if (e.getSource() == findBook) {
            findText = findI.getText();
            Thread findBookThread = new Thread(findBookAlg);
            findBookThread.start();
        }

        else if (e.getSource() == copy) {
            if (inShelf) {
                shelfI.selectAll();
                shelfI.copy();
            } else if (inID) {
                idI.selectAll();
                idI.copy();
            }
        } else if (e.getSource() == paste) {
            if (inShelf) {
                shelfI.paste();
            } else if (inID) {
                idI.paste();
            }
        } else if (e.getSource() == clear) {
            if (inShelf) {
                shelfI.setText("");
            } else if (inID) {
                idI.setText("");
            }
        }

        else if (e.getSource() == shelfT) {
            defaultVisible();
            shelfI.setVisible(true);
            shelfPane.setVisible(true);
            inShelf = true;

            copy.setVisible(true);
            paste.setVisible(true);
            clear.setVisible(true);

            repaint();
        } else if (e.getSource() == sectionT) {
            defaultVisible();
            sectionI.setVisible(true);
            sectionPane.setVisible(true);

            repaint();
        } else if (e.getSource() == indexT) {
            defaultVisible();
            indexI.setVisible(true);
            indexPane.setVisible(true);

            repaint();
        } else if (e.getSource() == pageT) {
            defaultVisible();
            pageI.setVisible(true);
            pagePane.setVisible(true);

            repaint();
        } else if (e.getSource() == findT) {
            defaultVisible();
            findI.setVisible(true);
            findPane.setVisible(true);
            findRand.setVisible(true);
            findBlank.setVisible(true);
            findBook.setVisible(true);

            repaint();
        }
        else if (e.getSource() == idT) {
            defaultVisible();
            idI.setVisible(true);
            idPane.setVisible(true);
            id.setVisible(true);
            inID = true;
            
            copy.setVisible(true);
            paste.setVisible(true);
            clear.setVisible(true);

            repaint();
        }
        
        else if (e.getSource() == backT) {
            defaultVisible();

            forward.setVisible(true);
            backward.setVisible(true);
            front.setVisible(true);
            back.setVisible(true);
            pageRand.setVisible(true);

            backT.setVisible(false);

            page.setVisible(true);
            pane.setVisible(true);

            inMenu = false;
            repaint();
        }
    }

    private void defaultVisible() {
        // set default visibilities
        forward.setVisible(false);
        backward.setVisible(false);
        front.setVisible(false);
        back.setVisible(false);
        pageRand.setVisible(false);
        
        backT.setVisible(true);

        shelfI.setVisible(false);
        sectionI.setVisible(false);
        indexI.setVisible(false);
        pageI.setVisible(false);
        findI.setVisible(false);
        idI.setVisible(false);

        shelfPane.setVisible(false);
        sectionPane.setVisible(false);
        indexPane.setVisible(false);
        pagePane.setVisible(false);
        findPane.setVisible(false);
        idPane.setVisible(false);
        
        id.setVisible(false);
        copy.setVisible(false);
        paste.setVisible(false);
        clear.setVisible(false);

        findRand.setVisible(false);
        findBlank.setVisible(false);
        findBook.setVisible(false);
        
        page.setVisible(false);
        pane.setVisible(false);

        inMenu = true;
        inShelf = false;
        inID = false;
    }

    @Override
    public void run() {}

    private void loadString(int alg, int stage) {
        if (alg == 1) {
            if (stage == 1) {
                loadString = "Getting Page #... 1/9";
            } else if (stage == 2) {
                loadString = "Getting Find Text... 2/9";
            } else if (stage == 3) {
                loadString = "Encrypting Text... 3/9";
            } else if (stage == 4) {
                loadString = "Reading Encrypted Text... 4/9";
            } else if (stage == 5) {
                loadString = "Substituting Text... 5/9";
            } else if (stage == 6) {
                loadString = "Decrypting Text... 6/9";
            } else if (stage == 7) {
                loadString = "Making Book... 7/9";
            } else if (stage == 8) {
                loadString = "Getting Location... 8/9";
            } else if (stage == 9) {
                loadString = "Setting Page #... 9/9";
            } else {
                loadString = "";
            }
        } else if (alg == 2) {
            if (stage == 1) {
                loadString = "Getting Shelf #... 1/5";
            } else if (stage == 2) {
                loadString = "Getting Section #... 2/5";
            } else if (stage == 3) {
                loadString = "Getting Index #... 3/5";
            } else if (stage == 4) {
                loadString = "Making Book... 4/5";
            } else if (stage == 5) {
                loadString = "Setting Page... 5/5";
            } else {
                loadString = "";
            }
        } else if (alg == 3) {
            if (stage == 1) {
                loadString = "Getting ID #... 1/4";
            } else if (stage == 2) {
                loadString = "Making Book... 2/4";
            } else if (stage == 3) {
                loadString = "Getting Location... 3/4";
            } else if (stage == 4) {
                loadString = "Setting Page... 4/4";
            } else {
                loadString = "";
            }
        } else if (alg == 4) {
            if (stage == 0) {
                loadString = "Text Not In Book... err";
            } else if (stage == 1) {
                loadString = "Locating Text... 1/3";
            } else if (stage == 2) {
                loadString = "Setting Page... 2/3";
            } else if (stage == 3) {
                loadString = "Returning Line and Character... 3/3";
            } else {
                loadString = "";
            }
        }

        repaint();
    }

    private void updatePage() {
        page.setText(currentBook.read());
        page.setCaretPosition(0);
    }
}

public class Library {
    public static void main(String[] args) {
        Amount a = new Amount();

        SwingUtilities.invokeLater(() -> {
            JFrame frame = new JFrame("The Library");
            Screen screen = new Screen(new Core(), new LibCipher(a.BOOK_AMOUNT));
            frame.add(screen);
            frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
            frame.pack();
            frame.setVisible(true);
        });
    }
}
