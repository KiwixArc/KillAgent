package pe.ong.chasca.killagent.ui;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.geom.RoundRectangle2D;

/**
 * Lightweight, non-focus-stealing desktop toast banner shown briefly on startup
 * to confirm that KILLAgent is active in the Windows System Tray.
 */
public final class StartupToastBanner {

    private static final int DISPLAY_DURATION_MS = 4000;
    private static final int MARGIN_PX = 16;

    private StartupToastBanner() {
    }

    /**
     * Displays the startup banner asynchronously on the Swing EDT for a few seconds.
     * Safe to invoke in headless or automated test environments (becomes a no-op).
     *
     * @param version     active KILLAgent version
     * @param cardPresent whether a DNIe card is currently inserted
     */
    public static void showAsync(String version, boolean cardPresent) {
        if (GraphicsEnvironment.isHeadless()) {
            return;
        }
        SwingUtilities.invokeLater(() -> {
            try {
                showOnEdt(version, cardPresent);
            } catch (Throwable ignored) {
                // Non-critical UI feedback must never interrupt daemon startup
            }
        });
    }

    private static void showOnEdt(String version, boolean cardPresent) {
        JWindow window = new JWindow();
        window.setAlwaysOnTop(true);
        window.setFocusableWindowState(false);

        Color bg = UIManager.getColor("Panel.background");
        if (bg == null) {
            bg = new Color(30, 41, 59);
        }
        Color fg = UIManager.getColor("Label.foreground");
        if (fg == null) {
            fg = new Color(241, 245, 249);
        }
        boolean isDark = (bg.getRed() + bg.getGreen() + bg.getBlue()) < 384;
        Color borderColor = isDark ? new Color(20, 184, 166, 170) : new Color(13, 148, 136, 180);
        Color mutedFg = isDark ? new Color(148, 163, 184) : new Color(71, 85, 105);

        JPanel root = new JPanel(new BorderLayout(10, 2));
        root.setBackground(bg);
        root.setBorder(new CompoundBorder(
                new LineBorder(borderColor, 1, true),
                new EmptyBorder(10, 14, 10, 14)
        ));

        JLabel dot = new JLabel("●");
        dot.setForeground(new Color(16, 185, 129));
        dot.setFont(dot.getFont().deriveFont(Font.BOLD, 14f));
        dot.setVerticalAlignment(SwingConstants.TOP);

        JPanel textCol = new JPanel(new GridLayout(2, 1, 0, 2));
        textCol.setOpaque(false);

        JLabel title = new JLabel("KILLAgent v" + version + " activo");
        title.setForeground(fg);
        title.setFont(title.getFont().deriveFont(Font.BOLD, 13f));

        String subtitleText = cardPresent
                ? "DNIe detectado · Listo en la bandeja del sistema"
                : "En ejecución en la bandeja del sistema";
        JLabel subtitle = new JLabel(subtitleText);
        subtitle.setForeground(mutedFg);
        subtitle.setFont(subtitle.getFont().deriveFont(Font.PLAIN, 11.5f));

        textCol.add(title);
        textCol.add(subtitle);

        root.add(dot, BorderLayout.WEST);
        root.add(textCol, BorderLayout.CENTER);

        window.setContentPane(root);
        window.pack();

        Rectangle workArea = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        int x = workArea.x + workArea.width - window.getWidth() - MARGIN_PX;
        int y = workArea.y + workArea.height - window.getHeight() - MARGIN_PX;
        window.setLocation(x, y);

        try {
            window.setShape(new RoundRectangle2D.Double(0, 0, window.getWidth(), window.getHeight(), 12, 12));
        } catch (UnsupportedOperationException ignored) {
        }

        Timer autoClose = new Timer(DISPLAY_DURATION_MS, e -> window.dispose());
        autoClose.setRepeats(false);

        root.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                autoClose.stop();
                window.dispose();
            }
        });

        window.setVisible(true);
        autoClose.start();
    }
}
