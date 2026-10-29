package com.passwordmanager;

public class IdentityItem extends VaultItem {
    private String title;
    private String firstName;
    private String middleName;
    private String lastName;
    private String username;
    private String company;
    private String ssn;
    private String passportNumber;
    private String licenseNumber;
    private String email;
    private String phone;
    private String address1;
    private String address2;
    private String city;
    private String state;
    private String postalCode;
    private String country;

    public IdentityItem() {
        super();
        this.type = "identity";
    }

    public IdentityItem(int userId, String name, String title, String firstName, String middleName, String lastName,
                        String username, String company, String ssn, String passportNumber, String licenseNumber,
                        String email, String phone, String address1, String address2, String city, String state,
                        String postalCode, String country, boolean favorite, String notes) {
        super(userId, name, favorite, notes, "identity");
        this.title = title;
        this.firstName = firstName;
        this.middleName = middleName;
        this.lastName = lastName;
        this.username = username;
        this.company = company;
        this.ssn = ssn;
        this.passportNumber = passportNumber;
        this.licenseNumber = licenseNumber;
        this.email = email;
        this.phone = phone;
        this.address1 = address1;
        this.address2 = address2;
        this.city = city;
        this.state = state;
        this.postalCode = postalCode;
        this.country = country;
    }

    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }

    public String getFirstName() { return firstName; }
    public void setFirstName(String firstName) { this.firstName = firstName; }

    public String getMiddleName() { return middleName; }
    public void setMiddleName(String middleName) { this.middleName = middleName; }

    public String getLastName() { return lastName; }
    public void setLastName(String lastName) { this.lastName = lastName; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getCompany() { return company; }
    public void setCompany(String company) { this.company = company; }

    public String getSsn() { return ssn; }
    public void setSsn(String ssn) { this.ssn = ssn; }

    public String getPassportNumber() { return passportNumber; }
    public void setPassportNumber(String passportNumber) { this.passportNumber = passportNumber; }

    public String getLicenseNumber() { return licenseNumber; }
    public void setLicenseNumber(String licenseNumber) { this.licenseNumber = licenseNumber; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getPhone() { return phone; }
    public void setPhone(String phone) { this.phone = phone; }

    public String getAddress1() { return address1; }
    public void setAddress1(String address1) { this.address1 = address1; }

    public String getAddress2() { return address2; }
    public void setAddress2(String address2) { this.address2 = address2; }

    public String getCity() { return city; }
    public void setCity(String city) { this.city = city; }

    public String getState() { return state; }
    public void setState(String state) { this.state = state; }

    public String getPostalCode() { return postalCode; }
    public void setPostalCode(String postalCode) { this.postalCode = postalCode; }

    public String getCountry() { return country; }
    public void setCountry(String country) { this.country = country; }

    public String getFullName() {
        StringBuilder sb = new StringBuilder();
        if (firstName != null && !firstName.trim().isEmpty()) sb.append(firstName.trim()).append(" ");
        if (lastName != null && !lastName.trim().isEmpty()) sb.append(lastName.trim());
        String res = sb.toString().trim();
        return res.isEmpty() ? "—" : res;
    }

    @Override
    public String getDisplayDetail() {
        if (email != null && !email.trim().isEmpty()) {
            return email;
        }
        String fullName = getFullName();
        if (!"—".equals(fullName)) {
            return fullName;
        }
        if (username != null && !username.trim().isEmpty()) {
            return username;
        }
        return "—";
    }
}
