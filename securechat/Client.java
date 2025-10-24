import java.awt.*;
import java.awt.event.*;
import java.io.*;
import java.net.Socket;
import javax.swing.*;
import javax.swing.border.EmptyBorder;

public class Client extends JFrame implements ActionListener {
    JTextField field1;
    JButton button1;
    static JPanel textArea1;

    static Socket socket;
    static DataInputStream dataInputStream;
    static DataOutputStream dataOutputStream;

    Boolean typing;
    private static CryptoUtils crypto; // per-connection crypto instance

    public Client() {
        setLayout(null);
        setSize(400, 600);
        setUndecorated(true);
        setLocation(820, 100);

        JLabel label1 = new JLabel("Client");
        label1.setBounds(10, 10, 200, 30);
        label1.setForeground(Color.WHITE);
        add(label1);

        JLabel label4 = new JLabel("online");
        label4.setBounds(220, 10, 100, 30);
        label4.setForeground(Color.WHITE);
        add(label4);

        Timer timer = new Timer(2000, e -> { if (!typing) label4.setText("online"); });

        field1 = new JTextField("Type a message");
        field1.setBounds(5, 560, 290, 35);
        field1.addFocusListener(new FocusAdapter() {
            public void focusGained(FocusEvent e) { if (field1.getText().equals("Type a message")) field1.setText(""); }
            public void focusLost(FocusEvent e) { if (field1.getText().isEmpty()) field1.setText("Type a message"); }
        });
        add(field1);

        field1.addKeyListener(new KeyAdapter() {
            public void keyPressed(KeyEvent e) { label4.setText("typing..."); timer.stop(); typing = true; }
            public void keyReleased(KeyEvent e) { typing = false; if (!timer.isRunning()) timer.start(); }
        });

        button1 = new JButton("Send");
        button1.setBounds(300, 560, 90, 35);
        button1.addActionListener(this);
        add(button1);

        textArea1 = new JPanel();
        textArea1.setLayout(new BoxLayout(textArea1, BoxLayout.Y_AXIS));
        textArea1.setBackground(Color.WHITE);

        JScrollPane scrollPane = new JScrollPane(textArea1, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        scrollPane.setBounds(7, 50, 385, 500);
        add(scrollPane);

        JPanel header = new JPanel();
        header.setLayout(null);
        header.setBackground(new Color(131, 58, 180));
        header.setBounds(0, 0, 400, 50);
        add(header);

        getContentPane().setBackground(Color.WHITE);
        setVisible(true);
    }

    public static JPanel formatLabel(String msg, boolean hacked) {
        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));

        JLabel label = new JLabel(msg);
        label.setFont(new Font("Tahoma", Font.PLAIN, 16));
        label.setOpaque(true);
        label.setBorder(new EmptyBorder(15, 15, 15, 100));
        if (hacked) {
            label.setBackground(new Color(255, 102, 102)); // red for tampered
        } else {
            label.setBackground(new Color(252, 183, 241)); // normal message
        }
        panel.add(label);
        return panel;
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new Client().setVisible(true));

        try {
            // Connect to MITM proxy (or server directly if no MITM)
            socket = new Socket("127.0.0.1", 6001); // MITM port
            System.out.println("[CLIENT] Connected to " + socket);

            dataInputStream = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            dataOutputStream = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));

            // Perform Diffie-Hellman key exchange
            crypto = CryptoUtils.performDHAsClient(dataInputStream, dataOutputStream);
            System.out.println("[CLIENT] DH complete.");

            // Receiver thread
            new Thread(() -> {
                try {
                    while (true) {
                        int len = dataInputStream.readInt();
                        byte[] enc = new byte[len];
                        dataInputStream.readFully(enc);

                        String msg;
                        boolean hacked = false;
                        try {
                            msg = crypto.decrypt(enc);
                        } catch (SecurityException | javax.crypto.AEADBadTagException se) {
                            msg = "[HACKED! MESSAGE TAMPERED]";
                            hacked = true;
                            System.out.println("[CLIENT] HMAC failed on incoming payload");
                        }

                        JPanel panel = formatLabel(msg, hacked);
                        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
                        left.setBackground(Color.WHITE);
                        left.add(panel);

                        SwingUtilities.invokeLater(() -> {
                            textArea1.add(left);
                            textArea1.revalidate();
                            textArea1.repaint();
                            JScrollBar bar = ((JScrollPane) textArea1.getParent().getParent()).getVerticalScrollBar();
                            bar.setValue(bar.getMaximum());
                        });
                    }
                } catch (Exception e) {
                    System.out.println("[CLIENT] Connection closed.");
                    try { socket.close(); } catch (IOException ignored) {}
                }
            }).start();

        } catch (Exception e) { e.printStackTrace(); }
    }

    @Override
    public void actionPerformed(ActionEvent ae) {
        try {
            String out = field1.getText().trim();
            if (out.isEmpty() || out.equals("Type a message")) return;

            JPanel panel2 = formatLabel(out, false);
            JPanel rightPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
            rightPanel.setBackground(Color.WHITE);
            rightPanel.add(panel2);
            textArea1.add(rightPanel);

            textArea1.add(Box.createVerticalStrut(5));
            textArea1.revalidate();
            textArea1.repaint();

            if (crypto == null) {
                System.out.println("[CLIENT] Crypto not initialized.");
                return;
            }

            byte[] enc = crypto.encrypt(out);
            if (dataOutputStream != null) {
                dataOutputStream.writeInt(enc.length);
                dataOutputStream.write(enc);
                dataOutputStream.flush();
            }

        } catch (Exception ex) {
            ex.printStackTrace();
        }
        field1.setText("");
    }
}