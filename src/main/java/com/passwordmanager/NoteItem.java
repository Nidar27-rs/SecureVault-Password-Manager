package com.passwordmanager;

public class NoteItem extends VaultItem {
    private String noteText;

    public NoteItem() {
        super();
        this.type = "note";
    }

    public NoteItem(int userId, String name, String noteText, boolean favorite, String notes) {
        super(userId, name, favorite, notes, "note");
        this.noteText = noteText;
    }

    public String getNoteText() { return noteText; }
    public void setNoteText(String noteText) { this.noteText = noteText; }

    @Override
    public String getDisplayDetail() {
        if (noteText == null || noteText.trim().isEmpty()) {
            return "—";
        }
        String clean = noteText.replace("\n", " ").replace("\r", " ").trim();
        if (clean.length() > 40) {
            return clean.substring(0, 37) + "...";
        }
        return clean;
    }
}
