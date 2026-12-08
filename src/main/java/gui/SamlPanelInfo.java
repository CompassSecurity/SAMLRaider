package gui;

import helpers.CertificateHelper;
import model.BurpCertificate;
import net.miginfocom.swing.MigLayout;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.io.Serial;
import java.security.cert.CertificateEncodingException;
import java.util.Date;
import java.util.List;

public class SamlPanelInfo extends JPanel {

	@Serial
	private static final long serialVersionUID = 1L;

	private final JLabel conditionNotBefore = new JLabel("");
	private final JLabel conditionNotAfter = new JLabel("");
	private final JLabel issuer = new JLabel("");

	private final JLabel signatureAlgorithm = new JLabel("");
	private final JLabel digestAlgorithm = new JLabel("");

	private final JLabel subject = new JLabel("");
	private final JLabel subjectConfNotBefore = new JLabel("");
	private final JLabel subjectConfNotAfter = new JLabel("");

	private final JLabel encryptedWith = new JLabel("");

	private final JPanel certificateInformationPanel = new JPanel();

	private static final String LABEL_CONSTRAINTS = "width 150!";
	private static final String VALUE_CONSTRAINTS = "width 200::, wrap";

	/**
	 * An embedded certificate to display. Either certificate or error is set.
	 */
	public record CertificateInfo(String location, BurpCertificate certificate, String error) {
	}

	public SamlPanelInfo() {
		super();
		initialize();
	}

	private void initialize() {
		var labelConstraints = LABEL_CONSTRAINTS;
		var valueConstraints = VALUE_CONSTRAINTS;

		var assertionInformationPanel = new JPanel();
		assertionInformationPanel.setBorder(BorderFactory.createTitledBorder("Assertion Information"));
		assertionInformationPanel.setLayout(new MigLayout());
		assertionInformationPanel.add(new JLabel("Condition Not Before:"), labelConstraints);
		assertionInformationPanel.add(conditionNotBefore, valueConstraints);
		assertionInformationPanel.add(new JLabel("Condition Not After:"), labelConstraints);
		assertionInformationPanel.add(conditionNotAfter, valueConstraints);
		assertionInformationPanel.add(new JLabel("Issuer:"), labelConstraints);
		assertionInformationPanel.add(issuer, valueConstraints);

		var signatureInformationPanel = new JPanel();
		signatureInformationPanel.setBorder(BorderFactory.createTitledBorder("Signature Information"));
		signatureInformationPanel.setLayout(new MigLayout());
		signatureInformationPanel.add(new JLabel("Signature Algorithm:"), labelConstraints);
		signatureInformationPanel.add(signatureAlgorithm, valueConstraints);
		signatureInformationPanel.add(new JLabel("Digest Algorithm:"), labelConstraints);
		signatureInformationPanel.add(digestAlgorithm, valueConstraints);


		var subjectInformationPanel = new JPanel();
		subjectInformationPanel.setBorder(BorderFactory.createTitledBorder("Subject Information"));
		subjectInformationPanel.setLayout(new MigLayout());
		subjectInformationPanel.add(new JLabel("Subject:"), labelConstraints);
		subjectInformationPanel.add(subject, valueConstraints);
		subjectInformationPanel.add(new JLabel("Subject Conf. Not Before:"), labelConstraints);
		subjectInformationPanel.add(subjectConfNotBefore, valueConstraints);
		subjectInformationPanel.add(new JLabel("Subject Conf. Not After:"), labelConstraints);
		subjectInformationPanel.add(subjectConfNotAfter, valueConstraints);

		var encryptionInformationPanel = new JPanel();
		encryptionInformationPanel.setBorder(BorderFactory.createTitledBorder("Encryption Information"));
		encryptionInformationPanel.setLayout(new MigLayout());
		encryptionInformationPanel.add(new JLabel("Encrypted with:"), labelConstraints);
		encryptionInformationPanel.add(encryptedWith, valueConstraints);

		certificateInformationPanel.setBorder(BorderFactory.createTitledBorder("Certificate Information"));
		certificateInformationPanel.setLayout(new MigLayout());

		var informationPanelConstraints = "wrap";

		var informationPanels = new JPanel();
		informationPanels.setLayout(new MigLayout());
		informationPanels.add(assertionInformationPanel, informationPanelConstraints);
		informationPanels.add(signatureInformationPanel, informationPanelConstraints);
		informationPanels.add(subjectInformationPanel, informationPanelConstraints);
		informationPanels.add(encryptionInformationPanel, informationPanelConstraints);
		informationPanels.add(certificateInformationPanel, informationPanelConstraints);

		var scrollPane = new JScrollPane(informationPanels);
		scrollPane.setBorder(new EmptyBorder(0, 0, 0, 0));

		setLayout(new BorderLayout());
		add(scrollPane, BorderLayout.CENTER);
	}

	public void setIssuer(String string){
		issuer.setText(string);
	}
	
	public void setSubject(String string){
		subject.setText(string);
	}
	
	public void setConditionNotBefore(String string){
		conditionNotBefore.setText(string);
	}
	
	public void setConditionNotAfter(String string){
		conditionNotAfter.setText(string);
	}
	
	public void setSubjectConfNotBefore(String string){
		subjectConfNotBefore.setText(string);
	}

	public void setSubjectConfNotAfter(String string){
		subjectConfNotAfter.setText(string);
	}
	
	public void setSignatureAlgorithm(String string){
		signatureAlgorithm.setText(string);
	}
	
	public void setDigestAlgorithm(String string){
		digestAlgorithm.setText(string);
	}
	
	public void setEncryptionAlgorithm(String string){
		encryptedWith.setText(string);
	}

	public void setCertificates(List<CertificateInfo> certificates) {
		certificateInformationPanel.removeAll();
		if (certificates == null || certificates.isEmpty()) {
			certificateInformationPanel.add(new JLabel("No embedded certificates"), "wrap");
		} else {
			for (int i = 0; i < certificates.size(); i++) {
				certificateInformationPanel.add(createCertificatePanel(i + 1, certificates.get(i)), "wrap");
			}
		}
		certificateInformationPanel.revalidate();
		certificateInformationPanel.repaint();
	}

	private JPanel createCertificatePanel(int number, CertificateInfo info) {
		var panel = new JPanel(new MigLayout());
		panel.setBorder(BorderFactory.createTitledBorder("Certificate #" + number + " (" + info.location() + ")"));
		if (info.certificate() == null) {
			addRow(panel, "Error:", info.error());
			return panel;
		}
		BurpCertificate cert = info.certificate();
		Date now = new Date();
		String validity = "";
		if (now.after(cert.getNotAfter())) {
			validity = " (EXPIRED)";
		} else if (now.before(cert.getNotBefore())) {
			validity = " (not yet valid)";
		}
		String fingerprint;
		try {
			fingerprint = CertificateHelper.sha256Fingerprint(cert.getCertificate());
		} catch (CertificateEncodingException e) {
			fingerprint = "Error: " + e.getMessage();
		}
		var x509 = cert.getCertificate();
		boolean selfSigned = x509.getSubjectX500Principal().equals(x509.getIssuerX500Principal());

		addRow(panel, "Subject:", cert.getSubject());
		addRow(panel, "Issuer:", cert.getIssuer());
		addRow(panel, "Serial Number:", cert.getSerialNumber());
		addRow(panel, "Not Before:", String.valueOf(cert.getNotBefore()));
		addRow(panel, "Not After:", cert.getNotAfter() + validity);
		addRow(panel, "Signature Algorithm:", cert.getSignatureAlgorithm());
		addRow(panel, "Public Key:", cert.getPublicKeyAlgorithm() + (cert.getKeySize() > 0 ? " " + cert.getKeySize() + " bit" : ""));
		addRow(panel, "SHA-256 Fingerprint:", fingerprint);
		addRow(panel, "Self-signed:", selfSigned ? "yes" : "no");
		return panel;
	}

	private static void addRow(JPanel panel, String label, String value) {
		panel.add(new JLabel(label), LABEL_CONSTRAINTS);
		var field = new JTextField(value == null ? "" : value);
		field.setEditable(false);
		field.setBorder(null);
		field.setOpaque(false);
		field.setCaretPosition(0);
		panel.add(field, VALUE_CONSTRAINTS);
	}

	public void clearAll(){
		setIssuer("");
		setSubject("");
		setConditionNotBefore("");
		setConditionNotAfter("");
		setSubjectConfNotBefore("");
		setSubjectConfNotAfter("");
		setSignatureAlgorithm("");
		setDigestAlgorithm("");
		setEncryptionAlgorithm("");
		certificateInformationPanel.removeAll();
		certificateInformationPanel.revalidate();
		certificateInformationPanel.repaint();
	}
}